//! Optional, explicitly configured publication authority. The privileged entry only accepts
//! numeric loopback routes; LocalAPI remains the sole owner of Serve merge and ETag policy.

use crate::localapi::{LocalApi, PublishError, PublishedRoute};
use crate::signal::{self, Events};
use crate::socket::{Cancellation, Operation};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, RawFd};
use std::path::Path;
use std::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

const MAX_FRAME: usize = 64 * 1024;
const MAX_ROUTES: usize = 64;
const MAX_TIMEOUT_MS: u64 = 30_000;
const MAX_DIAGNOSTICS: usize = 16 * 1024;
const INITIAL_FRAME_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Request {
  version: u8,
  dns_name: String,
  timeout_ms: u64,
  routes: Vec<Route>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Route {
  https_port: u16,
  bridge_port: u16,
}

// Empty payloads stay struct variants so every status enforces deny_unknown_fields.
#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "status", rename_all = "snake_case", deny_unknown_fields)]
enum Response {
  Ready {},
  Failed { message: String },
  TimedOut {},
  Interrupted { signal: i32 },
}

#[derive(Debug, Serialize)]
#[serde(transparent)]
struct ValidatedRequest(Request);

impl Request {
  fn validate(self) -> Result<ValidatedRequest, PublishError> {
    if self.version != 1 {
      return Err(failed("unsupported publisher protocol version"));
    }
    if self.timeout_ms == 0 || self.timeout_ms > MAX_TIMEOUT_MS {
      return Err(failed("publisher timeout must be between 1 and 30000 ms"));
    }
    if self.routes.is_empty() || self.routes.len() > MAX_ROUTES {
      return Err(failed("publisher requires between 1 and 64 routes"));
    }
    if !valid_dns_name(&self.dns_name) {
      return Err(failed("invalid publisher DNS name"));
    }
    let mut https = HashSet::with_capacity(self.routes.len());
    let mut bridges = HashSet::with_capacity(self.routes.len());
    for route in &self.routes {
      if route.https_port == 0 || route.bridge_port == 0 {
        return Err(failed("publisher ports must be nonzero"));
      }
      if crate::serve::RESERVED_FUNNEL_PORTS.contains(&route.https_port) {
        return Err(failed("publisher refuses reserved Funnel ports"));
      }
      if !https.insert(route.https_port) || !bridges.insert(route.bridge_port) {
        return Err(failed("duplicate publisher route port"));
      }
    }
    Ok(ValidatedRequest(self))
  }
}

impl ValidatedRequest {
  fn published_routes(self, actual_dns: &str) -> Result<Vec<PublishedRoute>, PublishError> {
    let request = self.0;
    if request.dns_name != actual_dns {
      return Err(failed("publisher DNS name does not match tailscaled"));
    }
    Ok(
      request
        .routes
        .into_iter()
        .map(|route| PublishedRoute {
          https_port: route.https_port,
          authority: format!("{}:{}", request.dns_name, route.https_port),
          bridge_url: format!("http://127.0.0.1:{}", route.bridge_port),
        })
        .collect(),
    )
  }
}

fn valid_dns_name(name: &str) -> bool {
  !name.is_empty()
    && name.len() <= 253
    && name.split('.').all(|label| {
      !label.is_empty()
        && label.len() <= 63
        && label
          .as_bytes()
          .first()
          .is_some_and(u8::is_ascii_alphanumeric)
        && label
          .as_bytes()
          .last()
          .is_some_and(u8::is_ascii_alphanumeric)
        && label
          .bytes()
          .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    })
}

fn failed(message: impl Into<String>) -> PublishError {
  PublishError::Failed(message.into())
}

#[derive(Default)]
struct Frame {
  bytes: Vec<u8>,
}

impl Frame {
  fn push(&mut self, bytes: &[u8]) -> Result<bool, PublishError> {
    if self.bytes.len() + bytes.len() > MAX_FRAME {
      return Err(failed("publisher frame exceeds 64 KiB"));
    }
    if let Some(end) = bytes.iter().position(|byte| *byte == b'\n') {
      if end + 1 != bytes.len() {
        return Err(failed("unexpected input after publisher frame"));
      }
      self.bytes.extend_from_slice(&bytes[..end]);
      Ok(true)
    } else {
      self.bytes.extend_from_slice(bytes);
      Ok(false)
    }
  }

  fn decode<T: serde::de::DeserializeOwned>(&self) -> Result<T, PublishError> {
    serde_json::from_slice(&self.bytes)
      .map_err(|error| failed(format!("invalid publisher frame: {error}")))
  }
}

fn read_frame(
  input: &mut (impl Read + AsRawFd),
  operation: &Operation<'_>,
) -> Result<Frame, PublishError> {
  let mut frame = Frame::default();
  let mut buffer = [0; 1024];
  loop {
    let count = operation.read(input, &mut buffer)?;
    if count == 0 {
      return Err(failed("publisher frame ended before newline"));
    }
    if frame.push(&buffer[..count])? {
      return Ok(frame);
    }
  }
}

fn nonblocking(fd: RawFd) -> Result<(), PublishError> {
  let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
  if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
    return Err(failed(format!(
      "configure publisher pipe: {}",
      io::Error::last_os_error()
    )));
  }
  Ok(())
}

fn encode_line(value: &impl Serialize) -> Result<Vec<u8>, PublishError> {
  let mut bytes = serde_json::to_vec(value)
    .map_err(|error| failed(format!("encode publisher frame: {error}")))?;
  bytes.push(b'\n');
  if bytes.len() > MAX_FRAME {
    return Err(failed("publisher frame exceeds 64 KiB"));
  }
  Ok(bytes)
}

/// Both directions must reach the kernel directly: buffered stdin could hide lease data from
/// raw-fd polling, and buffered stdout could acknowledge bytes not yet written to the pipe.
pub(crate) fn operational_io(input: RawFd, output: RawFd) -> Result<(File, File), PublishError> {
  fn duplicate(fd: RawFd) -> Result<File, PublishError> {
    let owned = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) };
    if owned < 0 {
      return Err(failed(format!(
        "duplicate publisher fd {fd}: {}",
        io::Error::last_os_error()
      )));
    }
    // fcntl returned a new descriptor owned only by this File, without opening any path.
    let file = unsafe { File::from_raw_fd(owned) };
    nonblocking(file.as_raw_fd())?;
    Ok(file)
  }
  Ok((duplicate(input)?, duplicate(output)?))
}

/// Privileged executable entry. Safe informational arguments are handled before the root check;
/// operational execution never reads configuration, environment, paths, or commands from callers.
pub fn main() -> i32 {
  let mut arguments = std::env::args_os().skip(1);
  match (arguments.next(), arguments.next()) {
    (Some(argument), None) if argument == "--version" => {
      println!("{}", env!("CARGO_PKG_VERSION"));
      return 0;
    }
    (Some(argument), None) if argument == "--help" => {
      println!("porthmeus-publisher\n\nRestricted LocalAPI publisher; no operational arguments.");
      return 0;
    }
    (None, None) => {}
    _ => {
      eprintln!("porthmeus-publisher accepts no operational arguments");
      return 2;
    }
  }
  if unsafe { libc::geteuid() } != 0 {
    eprintln!("porthmeus-publisher requires root; use the administrator-installed launcher");
    return 1;
  }
  let (mut input, mut output) = match operational_io(libc::STDIN_FILENO, libc::STDOUT_FILENO) {
    Ok(streams) => streams,
    Err(error) => {
      eprintln!("{error}");
      return 1;
    }
  };
  let result = serve(&mut input, &mut output, LocalApi::discover);
  match result {
    Ok(()) => 0,
    Err(error) => {
      let response = response_error(error);
      if let Ok(bytes) = encode_line(&response) {
        let operation = Operation::until(
          Instant::now() + Duration::from_millis(100),
          Cancellation::None,
        );
        let _ = operation.write_all(&mut output, &bytes);
      }
      1
    }
  }
}

/// Parses and validates the whole request before discovering or mutating the daemon.
/// Descriptors are made nonblocking before using Operation's deadline-bounded IO.
pub(crate) fn serve(
  input: &mut (impl Read + AsFd + AsRawFd),
  output: &mut (impl Write + AsRawFd),
  discover: impl FnOnce() -> Option<LocalApi>,
) -> Result<(), PublishError> {
  let deadline = Instant::now()
    .checked_add(INITIAL_FRAME_TIMEOUT)
    .ok_or_else(|| failed("publisher initial deadline is out of range"))?;
  serve_until(input, output, discover, deadline)
}

fn serve_until(
  input: &mut (impl Read + AsFd + AsRawFd),
  output: &mut (impl Write + AsRawFd),
  discover: impl FnOnce() -> Option<LocalApi>,
  deadline: Instant,
) -> Result<(), PublishError> {
  let operation = Operation::until(deadline, Cancellation::None);
  nonblocking(input.as_raw_fd())?;
  nonblocking(output.as_raw_fd())?;
  let request: Request = read_frame(input, &operation)?.decode()?;
  let request = request.validate()?;
  let api = discover().ok_or_else(|| {
    failed("no standard tailscaled LocalAPI socket; privileged CLI fallback is not permitted")
  })?;
  publish(&api, request, input, output)
}

fn response_error(error: PublishError) -> Response {
  match error {
    PublishError::TimedOut => Response::TimedOut {},
    PublishError::Interrupted(signal) => Response::Interrupted { signal },
    PublishError::Failed(mut message) => {
      // JSON escaping can expand each byte sixfold, so keep the complete line under 64 KiB.
      let mut end = message.len().min(8 * 1024);
      while !message.is_char_boundary(end) {
        end -= 1;
      }
      message.truncate(end);
      Response::Failed { message }
    }
  }
}

fn publish(
  api: &LocalApi,
  request: ValidatedRequest,
  input: &mut (impl Read + AsFd + AsRawFd),
  output: &mut (impl Write + AsRawFd),
) -> Result<(), PublishError> {
  let deadline = Instant::now()
    .checked_add(Duration::from_millis(request.0.timeout_ms))
    .ok_or_else(|| failed("publisher deadline is out of range"))?;
  let cancellation = Cancellation::Lifetime(input.as_fd());
  let node = crate::tailscale::parse_node(&api.status_cancellable(deadline, cancellation)?)?;
  let routes = request.published_routes(&node.dns_name)?;
  let mut session = api.open_routes_cancellable(&routes, deadline, cancellation)?;
  let ready = encode_line(&Response::Ready {})?;
  if Operation::new(Some(deadline), cancellation)
    .write_all(output, &ready)
    .is_err()
  {
    // Once acknowledgment writing begins, a second error frame could corrupt the first.
    // Closing the watch and stdout lets the client classify EOF or its original deadline.
    return Ok(());
  }
  loop {
    let Ok([lease, watch]) = signal::poll_with(
      None,
      &[
        (input.as_raw_fd(), libc::POLLIN),
        (session.fd(), libc::POLLIN),
      ],
      None,
    ) else {
      // Publication has already been acknowledged; termination must not emit a second frame.
      return Ok(());
    };
    if lease {
      return Ok(());
    }
    if watch && !session.drain() {
      return Ok(());
    }
  }
}

/// Owns the launcher and its stdin lifetime lease. No PID signal is ever sent to the launcher.
pub struct Session {
  child: Child,
  lease: Option<ChildStdin>,
  output: ChildStdout,
  diagnostics: ChildStderr,
  tail: Vec<u8>,
  diagnostics_open: bool,
  output_nonblocking: bool,
}

/// Starts only the explicitly configured executable; there is no permission retry or fallback.
pub fn start(
  program: &Path,
  routes: &[PublishedRoute],
  deadline: Instant,
  events: &Events,
) -> Result<Session, PublishError> {
  let deadline = deadline.min(Instant::now() + Duration::from_millis(MAX_TIMEOUT_MS));
  let operation = Operation::until(deadline, Cancellation::Signals(events));
  operation.check()?;
  if !program.is_absolute() {
    return Err(failed("publisher executable must be an absolute path"));
  }
  let remaining = deadline.saturating_duration_since(Instant::now());
  let timeout_ms = u64::try_from(remaining.as_millis())
    .unwrap_or(MAX_TIMEOUT_MS)
    .min(MAX_TIMEOUT_MS);
  if timeout_ms == 0 {
    return Err(PublishError::TimedOut);
  }
  let request = client_request(routes, timeout_ms)?;
  let bytes = encode_line(&request)?;
  let mut child = Command::new(program)
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .map_err(|error| failed(format!("start publisher {}: {error}", program.display())))?;
  let lease = child
    .stdin
    .take()
    .ok_or_else(|| failed("publisher stdin is unavailable"))?;
  let output = child
    .stdout
    .take()
    .ok_or_else(|| failed("publisher stdout is unavailable"))?;
  let diagnostics = child
    .stderr
    .take()
    .ok_or_else(|| failed("publisher stderr is unavailable"))?;
  let mut session = Session {
    child,
    lease: Some(lease),
    output,
    diagnostics,
    tail: Vec::new(),
    diagnostics_open: false,
    output_nonblocking: false,
  };
  let result = (|| {
    nonblocking(session.diagnostics.as_raw_fd())?;
    session.diagnostics_open = true;
    nonblocking(session.output.as_raw_fd())?;
    session.output_nonblocking = true;
    let lease = session
      .lease
      .as_mut()
      .ok_or_else(|| failed("publisher lease is closed"))?;
    nonblocking(lease.as_raw_fd())?;
    operation.write_all(lease, &bytes)?;
    session.read_ready(&operation, deadline)
  })();
  if let Err(error) = result {
    let cleanup = session.settle();
    return Err(match error {
      PublishError::Failed(mut message) => {
        if let Err(cleanup) = cleanup {
          message.push('\n');
          message.push_str(&cleanup.to_string());
        }
        if !session.tail.is_empty() {
          message.push('\n');
          message.push_str(&String::from_utf8_lossy(&session.tail));
        }
        failed(message)
      }
      other => {
        // Keep timeout/signal provenance typed while retaining secondary cleanup diagnostics.
        if let Err(cleanup) = cleanup {
          eprintln!("{cleanup}");
        }
        if !session.tail.is_empty() {
          eprintln!("{}", String::from_utf8_lossy(&session.tail));
        }
        other
      }
    });
  }
  Ok(session)
}

fn client_request(
  routes: &[PublishedRoute],
  timeout_ms: u64,
) -> Result<ValidatedRequest, PublishError> {
  if routes.len() > MAX_ROUTES {
    return Err(failed("publisher requires at most 64 routes"));
  }
  let first = routes
    .first()
    .ok_or_else(|| failed("publisher requires at least one route"))?;
  let suffix = format!(":{}", first.https_port);
  let dns_name = first
    .authority
    .strip_suffix(&suffix)
    .ok_or_else(|| failed("invalid publisher route authority"))?
    .to_string();
  let mut numeric = Vec::with_capacity(routes.len());
  for route in routes {
    if route.authority != format!("{dns_name}:{}", route.https_port) {
      return Err(failed("publisher routes must share one DNS name"));
    }
    let bridge_port = route
      .bridge_url
      .strip_prefix("http://127.0.0.1:")
      .and_then(|port| port.parse::<u16>().ok())
      .ok_or_else(|| failed("publisher bridge must be a numeric loopback HTTP port"))?;
    if route.bridge_url != format!("http://127.0.0.1:{bridge_port}") {
      return Err(failed(
        "publisher bridge must be a canonical numeric loopback URL",
      ));
    }
    numeric.push(Route {
      https_port: route.https_port,
      bridge_port,
    });
  }
  let request = Request {
    version: 1,
    dns_name,
    timeout_ms,
    routes: numeric,
  };
  request.validate()
}

impl Session {
  pub fn fd(&self) -> RawFd {
    self.output.as_raw_fd()
  }

  /// Ready is the only stdout frame. Any later data or EOF ends this session.
  pub fn drain(&mut self) -> bool {
    self.drain_diagnostics();
    let mut byte = [0];
    match self.output.read(&mut byte) {
      Err(error) if error.kind() == ErrorKind::WouldBlock => true,
      Err(error) if error.kind() == ErrorKind::Interrupted => true,
      Ok(_) | Err(_) => false,
    }
  }

  pub fn stop(mut self, stderr: &mut dyn Write, ready: bool) -> Result<(), PublishError> {
    let result = self.settle().and_then(|status| {
      if status.success() {
        Ok(())
      } else {
        Err(failed(format!("publisher exited unsuccessfully: {status}")))
      }
    });
    if (!ready || result.is_err()) && !self.tail.is_empty() {
      let _ = stderr.write_all(&self.tail);
    }
    result
  }

  fn read_ready(
    &mut self,
    operation: &Operation<'_>,
    deadline: Instant,
  ) -> Result<(), PublishError> {
    let mut frame = Frame::default();
    let mut buffer = [0; 1024];
    loop {
      operation.check()?;
      self.drain_diagnostics();
      match self.output.read(&mut buffer) {
        Ok(0) => return Err(failed("publisher exited before confirming publication")),
        Ok(count) => {
          if frame.push(&buffer[..count])? {
            let response = frame.decode()?;
            operation.check()?;
            return match response {
              Response::Ready {} => {
                if self
                  .child
                  .try_wait()
                  .map_err(|error| failed(error.to_string()))?
                  .is_some()
                {
                  Err(failed("publisher exited at publication acknowledgment"))
                } else {
                  Ok(())
                }
              }
              Response::Failed { message } => Err(failed(message)),
              Response::TimedOut {} => Err(PublishError::TimedOut),
              Response::Interrupted { signal }
                if matches!(signal, libc::SIGINT | libc::SIGTERM | libc::SIGHUP) =>
              {
                Err(PublishError::Interrupted(signal))
              }
              Response::Interrupted { .. } => Err(failed("invalid publisher interruption signal")),
            };
          }
        }
        Err(error) if error.kind() == ErrorKind::WouldBlock => {
          operation.wait_pipes(self.fd(), self.diagnostic_fd(), deadline)?;
        }
        Err(error) if error.kind() == ErrorKind::Interrupted => {}
        Err(error) => return Err(failed(format!("read publisher response: {error}"))),
      }
    }
  }

  fn diagnostic_fd(&self) -> RawFd {
    if self.diagnostics_open {
      self.diagnostics.as_raw_fd()
    } else {
      -1
    }
  }

  fn drain_diagnostics(&mut self) {
    if !self.diagnostics_open {
      return;
    }
    let mut buffer = [0; 4096];
    // Bound work as well as retained memory, even when a broken launcher writes continuously.
    for _ in 0..16 {
      match self.diagnostics.read(&mut buffer) {
        Ok(0) => {
          self.diagnostics_open = false;
          break;
        }
        Ok(count) => {
          let excess = (self.tail.len() + count).saturating_sub(MAX_DIAGNOSTICS);
          self.tail.drain(..excess);
          self.tail.extend_from_slice(&buffer[..count]);
        }
        Err(error) if error.kind() == ErrorKind::Interrupted => {}
        Err(error) if error.kind() == ErrorKind::WouldBlock => break,
        Err(_) => {
          self.diagnostics_open = false;
          break;
        }
      }
    }
  }

  fn discard_output(&mut self) {
    if !self.output_nonblocking {
      return;
    }
    let mut buffer = [0; 4096];
    for _ in 0..16 {
      match self.output.read(&mut buffer) {
        Ok(0) => break,
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::Interrupted => {}
        Err(_) => break,
      }
    }
  }

  fn settle(&mut self) -> Result<ExitStatus, PublishError> {
    self.lease.take();
    let operation = Operation::new(None, Cancellation::None);
    loop {
      self.drain_diagnostics();
      self.discard_output();
      match self.child.try_wait() {
        Ok(Some(status)) => {
          self.drain_diagnostics();
          return Ok(status);
        }
        Err(error) => return Err(failed(format!("reap publisher: {error}"))),
        Ok(None) => {}
      }
      // A child can close both output pipes before exiting; cap that case too.
      let until = Instant::now() + Duration::from_millis(10);
      if operation
        .wait_pipes(-1, self.diagnostic_fd(), until)
        .is_err()
      {
        return Err(failed(
          "publisher did not exit after its lifetime lease closed",
        ));
      }
    }
  }
}

impl Drop for Session {
  fn drop(&mut self) {
    // Explicit stop settles and reaps; an unwind or supervisor death still closes the lease.
    self.lease.take();
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::fs::File;
  use std::os::fd::FromRawFd;
  use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
  use std::path::PathBuf;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{mpsc, LazyLock};
  use std::thread;

  static NEXT: AtomicU64 = AtomicU64::new(0);
  static EVENTS: LazyLock<Events> =
    LazyLock::new(|| Events::install(&[]).expect("publisher signal events"));

  fn request() -> serde_json::Value {
    serde_json::json!({
      "version": 1,
      "dns_name": "node.ts.net",
      "timeout_ms": 1000,
      "routes": [{"https_port": 5173, "bridge_port": 30001}],
    })
  }

  fn route() -> PublishedRoute {
    PublishedRoute {
      https_port: 5173,
      authority: "node.ts.net:5173".into(),
      bridge_url: "http://127.0.0.1:30001".into(),
    }
  }

  fn pipe() -> (File, File) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    for fd in fds {
      assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
        0
      );
    }
    unsafe { (File::from_raw_fd(fds[0]), File::from_raw_fd(fds[1])) }
  }

  fn reject_before_discovery(bytes: Vec<u8>) {
    let (mut input, mut writer) = pipe();
    let (_response, mut output) = pipe();
    let sender = thread::spawn(move || {
      let _ = writer.write_all(&bytes);
    });
    let result = serve(&mut input, &mut output, || {
      panic!("invalid batch must not even discover a LocalAPI socket")
    });
    assert!(matches!(result, Err(PublishError::Failed(_))));
    drop(input);
    sender.join().unwrap();
  }

  #[test]
  fn private_wire_constructs_only_the_validated_numeric_loopback_routes() {
    let wire = client_request(&[route()], 1000).unwrap();
    let value = serde_json::to_value(&wire).unwrap();
    assert_eq!(value, request());
    let routes = wire.published_routes("node.ts.net").unwrap();
    assert_eq!(routes[0].https_port, 5173);
    assert_eq!(routes[0].authority, "node.ts.net:5173");
    assert_eq!(routes[0].bridge_url, "http://127.0.0.1:30001");
    assert!(client_request(&[route()], 1)
      .unwrap()
      .published_routes("another.ts.net")
      .is_err());
  }

  #[test]
  fn entire_invalid_batch_is_rejected_before_daemon_discovery() {
    let mut cases = Vec::new();
    for version in [0, 2] {
      let mut value = request();
      value["version"] = version.into();
      cases.push(value);
    }
    for timeout in [0, 30001, u64::MAX] {
      let mut value = request();
      value["timeout_ms"] = timeout.into();
      cases.push(value);
    }
    for dns in [
      "",
      "node.ts.net.",
      "node:443",
      "-node.ts.net",
      "node/ts.net",
    ] {
      let mut value = request();
      value["dns_name"] = dns.into();
      cases.push(value);
    }
    for port in [0, 443, 8443, 10000] {
      let mut value = request();
      value["routes"][0]["https_port"] = port.into();
      cases.push(value);
    }
    let mut zero_bridge = request();
    zero_bridge["routes"][0]["bridge_port"] = 0.into();
    cases.push(zero_bridge);
    for routes in [
      serde_json::json!([]),
      serde_json::json!([
        {"https_port": 5173, "bridge_port": 30001},
        {"https_port": 5173, "bridge_port": 30002},
      ]),
      serde_json::json!([
        {"https_port": 5173, "bridge_port": 30001},
        {"https_port": 5174, "bridge_port": 30001},
      ]),
      serde_json::json!([
        {"https_port": 5173, "bridge_port": 30001},
        {"https_port": 443, "bridge_port": 30002},
      ]),
      serde_json::Value::Array(
        (0..65)
          .map(|offset| {
            serde_json::json!({
              "https_port": 20000 + offset, "bridge_port": 30000 + offset,
            })
          })
          .collect(),
      ),
    ] {
      let mut value = request();
      value["routes"] = routes;
      cases.push(value);
    }
    for value in cases {
      let mut bytes = serde_json::to_vec(&value).unwrap();
      bytes.push(b'\n');
      reject_before_discovery(bytes);
    }
  }

  #[test]
  fn unknown_duplicate_malformed_oversized_and_truncated_frames_never_discover() {
    let mut unknown = request();
    unknown["command"] = "/bin/sh".into();
    let mut unknown_route = request();
    unknown_route["routes"][0]["path"] = "/srv/private".into();
    let mut extra = encode_line(&request()).unwrap();
    extra.extend_from_slice(b"another frame\n");
    for frame in [
      encode_line(&unknown).unwrap(),
      encode_line(&unknown_route).unwrap(),
      b"{\"version\":1,\"version\":1}\n".to_vec(),
      b"{ definitely not JSON }\n".to_vec(),
      serde_json::to_vec(&request()).unwrap(),
      vec![b'x'; MAX_FRAME + 1],
      extra,
    ] {
      reject_before_discovery(frame);
    }
  }

  #[test]
  fn request_limits_accept_exactly_sixty_four_unique_routes_and_thirty_seconds() {
    let mut value = request();
    value["timeout_ms"] = MAX_TIMEOUT_MS.into();
    value["routes"] = serde_json::Value::Array(
      (0..64)
        .map(|offset| {
          serde_json::json!({
            "https_port": 20000 + offset, "bridge_port": 30000 + offset,
          })
        })
        .collect(),
    );
    let request: Request = serde_json::from_value(value).unwrap();
    assert_eq!(
      request
        .validate()
        .unwrap()
        .published_routes("node.ts.net")
        .unwrap()
        .len(),
      64
    );
  }

  #[test]
  fn partial_drip_frame_reads_retain_the_original_absolute_deadline() {
    let (mut input, mut writer) = pipe();
    nonblocking(input.as_raw_fd()).unwrap();
    let (stop, stopped) = mpsc::channel();
    let sender = thread::spawn(move || {
      while stopped.recv_timeout(Duration::from_millis(5)).is_err() {
        if writer.write_all(b" ").is_err() {
          break;
        }
      }
    });
    let began = Instant::now();
    let operation = Operation::until(began + Duration::from_millis(60), Cancellation::None);
    assert!(matches!(
      read_frame(&mut input, &operation),
      Err(PublishError::TimedOut)
    ));
    assert!(began.elapsed() < Duration::from_secs(1));
    stop.send(()).unwrap();
    sender.join().unwrap();
  }

  #[test]
  fn initial_frame_is_bounded_before_discovery_for_silence_and_drips() {
    for drip in [false, true] {
      let (mut input, mut writer) = pipe();
      let (_unused, mut output) = pipe();
      let (stop, stopped) = mpsc::channel();
      let sender = thread::spawn(move || {
        while stopped.recv_timeout(Duration::from_millis(5)).is_err() {
          if drip && writer.write_all(b" ").is_err() {
            break;
          }
        }
      });
      let began = Instant::now();
      let result = serve_until(
        &mut input,
        &mut output,
        || panic!("an incomplete initial frame must not discover the daemon"),
        began + Duration::from_millis(60),
      );
      assert!(matches!(result, Err(PublishError::TimedOut)));
      assert!(began.elapsed() < Duration::from_secs(1));
      stop.send(()).unwrap();
      sender.join().unwrap();
    }
  }

  #[test]
  fn client_refuses_url_paths_remote_hosts_and_inconsistent_authorities() {
    for bridge in [
      "http://127.0.0.1:30001/path",
      "http://127.0.0.1:+30001",
      "http://127.0.0.1:030001",
      "http://localhost:30001",
      "http://192.0.2.1:30001",
      "unix:/run/rex/serve.sock",
    ] {
      let mut invalid = route();
      invalid.bridge_url = bridge.into();
      assert!(client_request(&[invalid], 1000).is_err());
    }
    let mut another = route();
    another.https_port = 5174;
    another.authority = "another.ts.net:5174".into();
    assert!(client_request(&[route(), another], 1000).is_err());
  }

  struct Launcher {
    directory: PathBuf,
    program: PathBuf,
    closed: PathBuf,
  }

  impl Launcher {
    fn new(body: &str) -> Self {
      let directory = std::env::temp_dir().join(format!(
        "pm-publisher-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
      ));
      std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
      let program = directory.join("launcher");
      let closed = directory.join("closed");
      let quoted = closed.to_str().unwrap().replace('\'', "'\\''");
      // The trap records settlement whether the request arrived or the lease closed first.
      let script = format!(
        "#!/bin/sh\ntrap 'printf closed > {quoted}' EXIT\nIFS= read -r request || exit 1\n\
         {body}\nwhile IFS= read -r extra; do :; done\n"
      );
      std::fs::write(&program, script).unwrap();
      std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o700)).unwrap();
      Self {
        directory,
        program,
        closed,
      }
    }
  }

  impl Drop for Launcher {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.directory);
    }
  }

  #[test]
  fn operational_output_reaches_the_kernel_without_newline_or_flush() {
    let (input, _lease) = pipe();
    let (mut response, output) = pipe();
    let (_operational_input, mut operational_output) =
      operational_io(input.as_raw_fd(), output.as_raw_fd()).unwrap();
    operational_output.write_all(b"partial frame").unwrap();
    nonblocking(response.as_raw_fd()).unwrap();
    let operation = Operation::until(
      Instant::now() + Duration::from_millis(50),
      Cancellation::None,
    );
    let mut bytes = [0; 32];
    let count = operation.read(&mut response, &mut bytes).unwrap();
    assert_eq!(&bytes[..count], b"partial frame");
  }

  #[test]
  fn client_acknowledgment_holds_the_stdin_lease_until_explicit_stop() {
    let launcher = Launcher::new(concat!(
      "printf 'normal publisher diagnostic' >&2\n",
      "printf '%s\\n' '{\"status\":\"ready\"}'",
    ));
    let mut session = start(
      &launcher.program,
      &[route()],
      Instant::now() + Duration::from_secs(1),
      &EVENTS,
    )
    .unwrap();
    assert!(
      !launcher.closed.exists(),
      "publication owns an open lifetime lease"
    );
    assert!(
      session.drain(),
      "quiet stdout keeps the acknowledged publisher alive"
    );
    let mut diagnostics = Vec::new();
    session.stop(&mut diagnostics, true).unwrap();
    assert_eq!(std::fs::read(&launcher.closed).unwrap(), b"closed");
    assert!(diagnostics.is_empty());
  }

  #[test]
  fn strict_response_errors_close_the_lease_and_preserve_typed_provenance() {
    for (response, expected) in [
      (
        r#"{"status":"failed","message":"protected-route-denial"}"#,
        0,
      ),
      (r#"{"status":"timed_out"}"#, 1),
      (r#"{"status":"interrupted","signal":15}"#, 2),
      (r#"{"status":"ready","unexpected":true}"#, 3),
      (r#"{"status":"timed_out","unexpected":true}"#, 3),
      (
        r#"{"status":"failed","message":"denied","unexpected":true}"#,
        3,
      ),
      (
        r#"{"status":"interrupted","signal":15,"unexpected":true}"#,
        3,
      ),
      (r#"{"status":"unknown"}"#, 3),
      (r#"{"status":"interrupted","signal":0}"#, 3),
      (r#"{"status":"interrupted","signal":-1}"#, 3),
      (r#"{"status":"interrupted","signal":2147483647}"#, 3),
    ] {
      let launcher = Launcher::new(&format!("printf '%s\\n' '{response}'"));
      let result = start(
        &launcher.program,
        &[route()],
        Instant::now() + Duration::from_secs(1),
        &EVENTS,
      );
      match (expected, result) {
        (0, Err(PublishError::Failed(message))) => {
          assert!(message.contains("protected-route-denial"));
        }
        (1, Err(PublishError::TimedOut)) | (2, Err(PublishError::Interrupted(15))) => {}
        (3, Err(PublishError::Failed(_))) => {}
        (_, Err(error)) => panic!("unexpected error for {response}: {error}"),
        (_, Ok(_)) => panic!("invalid response acknowledged publication: {response}"),
      }
      assert!(
        launcher.closed.exists(),
        "startup failure settles its owned launcher"
      );
    }
  }

  #[test]
  fn incomplete_output_deadline_closes_and_reaps_the_launcher_without_signaling_it() {
    for body in ["", "printf '{'"] {
      let launcher = Launcher::new(body);
      let began = Instant::now();
      let result = start(
        &launcher.program,
        &[route()],
        began + Duration::from_millis(100),
        &EVENTS,
      );
      assert!(matches!(result, Err(PublishError::TimedOut)));
      assert!(began.elapsed() < Duration::from_secs(1));
      assert!(
        launcher.closed.exists(),
        "closing stdin releases blocked startup"
      );
    }
  }

  #[test]
  fn unsuccessful_helper_exit_is_a_cleanup_error_not_a_fake_success() {
    let launcher = Launcher::new(concat!(
      "printf '%s\\n' '{\"status\":\"ready\"}'\n",
      "while IFS= read -r extra; do :; done\n",
      "printf 'publisher-cleanup-failed: release rejected' >&2\nexit 7",
    ));
    let session = start(
      &launcher.program,
      &[route()],
      Instant::now() + Duration::from_secs(1),
      &EVENTS,
    )
    .unwrap();
    let mut diagnostics = Vec::new();
    let error = session.stop(&mut diagnostics, true).unwrap_err();
    assert!(matches!(error, PublishError::Failed(message) if message.contains('7')));
    assert_eq!(diagnostics, b"publisher-cleanup-failed: release rejected");
  }

  #[test]
  fn helper_death_retains_only_a_bounded_diagnostic_tail() {
    let launcher = Launcher::new(concat!(
      "i=0\nwhile [ \"$i\" -lt 200 ]; do\n",
      "printf '%0200d' 0 >&2\ni=$((i + 1))\ndone\n",
      "printf publisher-diagnostic-end >&2\nexit 1",
    ));
    let error = start(
      &launcher.program,
      &[route()],
      Instant::now() + Duration::from_secs(2),
      &EVENTS,
    )
    .err()
    .expect("launcher failed without acknowledgment");
    let PublishError::Failed(message) = error else {
      panic!("helper death must remain an operational failure");
    };
    assert!(message.ends_with("publisher-diagnostic-end"));
    assert!(message.len() <= MAX_DIAGNOSTICS + 128);
  }

  #[test]
  fn every_response_variant_rejects_unknown_fields() {
    for response in [
      Response::Ready {},
      Response::Failed {
        message: "denied".into(),
      },
      Response::TimedOut {},
      Response::Interrupted { signal: 15 },
    ] {
      let mut value = serde_json::to_value(response).unwrap();
      value["unexpected"] = true.into();
      let frame = value.to_string();
      assert!(
        serde_json::from_str::<Response>(&frame).is_err(),
        "unknown response fields accepted: {frame}"
      );
    }
  }

  #[test]
  fn encoded_error_diagnostics_remain_bounded_even_with_json_escaping() {
    let response = response_error(failed("\u{0001}".repeat(MAX_FRAME)));
    assert!(encode_line(&response).unwrap().len() <= MAX_FRAME);
    assert!(matches!(
      response_error(PublishError::TimedOut),
      Response::TimedOut {}
    ));
    assert!(matches!(
      response_error(PublishError::Interrupted(15)),
      Response::Interrupted { signal: 15 }
    ));
  }
}
