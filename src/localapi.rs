//! Minimal client for tailscaled's LocalAPI over its Unix socket. Porthmeus holds
//! the foreground Serve session itself instead of keeping a `tailscale serve`
//! process (a ~28 MB Go runtime) alive for the whole run.

use crate::signal::Events;
use crate::socket::{Cancellation, Error as SocketError, Operation};
use serde::Deserialize;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// Where tailscaled listens: Linux distributions, then the open-source
/// macOS daemon. The macOS GUI app has no socket; Porthmeus uses its CLI.
const SOCKETS: [&str; 3] = [
  "/run/tailscale/tailscaled.sock",
  "/var/run/tailscale/tailscaled.sock",
  "/var/run/tailscaled.socket",
];
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const SET_ATTEMPTS: u64 = 4;
/// NotifyInitialState: the first notification carries this watch session's
/// SessionID, which the Serve route is keyed by. Every later notification is
/// discarded by `Session::drain`. tailscaled rejects the removed
/// NotifyRateLimit (1 << 8) and NotifyInitialNetMap (1 << 3) bits with a 400.
const WATCH_MASK: u32 = 1 << 1;

pub struct LocalApi {
  socket: PathBuf,
}

struct Response {
  status: u16,
  etag: Option<String>,
  body: Vec<u8>,
}

/// A foreground Serve route. tailscaled deletes it when this connection
/// closes, including when Porthmeus is killed outright.
pub struct Session {
  stream: UnixStream,
}

#[derive(Deserialize)]
struct Notify {
  #[serde(rename = "SessionID", default)]
  session_id: String,
}

#[derive(Debug)]
pub enum PublishError {
  TimedOut,
  Interrupted(i32),
  Failed(String),
}

impl From<String> for PublishError {
  fn from(error: String) -> Self {
    Self::Failed(error)
  }
}

impl std::fmt::Display for PublishError {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::TimedOut => formatter.write_str("Tailscale Serve operation timed out"),
      Self::Interrupted(signal) => {
        write!(
          formatter,
          "Tailscale Serve operation interrupted by signal {signal}"
        )
      }
      Self::Failed(error) => formatter.write_str(error),
    }
  }
}

impl std::error::Error for PublishError {}

impl From<SocketError> for PublishError {
  fn from(error: SocketError) -> Self {
    match error {
      SocketError::TimedOut => Self::TimedOut,
      SocketError::Interrupted(signal) => Self::Interrupted(signal),
      SocketError::Io(error) => Self::Failed(error.to_string()),
    }
  }
}

impl PublishError {
  fn context(self, action: impl std::fmt::Display) -> Self {
    match self {
      Self::Failed(error) => Self::Failed(format!("{action}: {error}")),
      other => other,
    }
  }
}

#[derive(Clone, Copy, Default)]
struct Startup<'a> {
  deadline: Option<Instant>,
  cancellation: Cancellation<'a>,
}

impl<'a> Startup<'a> {
  fn operation(self) -> Operation<'a> {
    Operation::new(self.deadline, self.cancellation)
  }
}

impl LocalApi {
  pub fn discover() -> Option<Self> {
    SOCKETS.iter().find_map(|path| {
      let is_socket = std::fs::metadata(path)
        .map(|metadata| metadata.file_type().is_socket())
        .unwrap_or(false);
      is_socket.then(|| Self {
        socket: PathBuf::from(path),
      })
    })
  }

  pub fn status(&self) -> Result<String, String> {
    self
      .status_with(Startup::default())
      .map_err(|error| error.to_string())
  }

  pub(crate) fn status_cancellable(
    &self,
    deadline: Instant,
    cancellation: Cancellation<'_>,
  ) -> Result<String, PublishError> {
    self.status_with(Startup {
      deadline: Some(deadline),
      cancellation,
    })
  }

  fn status_with(&self, startup: Startup<'_>) -> Result<String, PublishError> {
    let response = self.exchange(
      "GET",
      "/localapi/v0/status?peers=false",
      None,
      None,
      startup,
    )?;
    expect_ok(&response, "status")?;
    String::from_utf8(response.body)
      .map_err(|error| PublishError::Failed(format!("parse status: {error}")))
  }

  pub(crate) fn open_routes_cancellable(
    &self,
    routes: &[PublishedRoute],
    deadline: Instant,
    cancellation: Cancellation<'_>,
  ) -> Result<Session, PublishError> {
    self.open_route_with(
      routes,
      Startup {
        deadline: Some(deadline),
        cancellation,
      },
    )
  }

  /// The Serve config JSON and its ETag.
  pub fn serve_config(&self) -> Result<(String, String), String> {
    self
      .serve_config_with(Startup::default())
      .map_err(|error| error.to_string())
  }

  fn serve_config_with(&self, startup: Startup<'_>) -> Result<(String, String), PublishError> {
    let response = self.exchange("GET", "/localapi/v0/serve-config", None, None, startup)?;
    expect_ok(&response, "Serve config")?;
    let etag = response.etag.ok_or_else(|| {
      PublishError::Failed("read Serve config: tailscaled sent no ETag".to_string())
    })?;
    let body =
      String::from_utf8(response.body).map_err(|error| format!("parse Serve config: {error}"))?;
    Ok((body, etag))
  }

  /// Opens a watch session and adds every route in `routes` as its
  /// foreground routes, retrying when another client changed the config.
  pub fn open_route(&self, routes: &[PublishedRoute]) -> Result<Session, String> {
    self
      .open_route_with(routes, Startup::default())
      .map_err(|error| error.to_string())
  }

  /// Publishes within an absolute startup deadline, observing termination
  /// signals without consuming them. Every request is also capped at five
  /// seconds. Failure closes the foreground watch, including a late success.
  pub fn open_route_until(
    &self,
    routes: &[PublishedRoute],
    deadline: Instant,
    events: &Events,
  ) -> Result<Session, PublishError> {
    self.open_route_with(
      routes,
      Startup {
        deadline: Some(deadline),
        cancellation: Cancellation::Signals(events),
      },
    )
  }

  fn open_route_with(
    &self,
    routes: &[PublishedRoute],
    startup: Startup<'_>,
  ) -> Result<Session, PublishError> {
    let (stream, session_id) = self.watch(startup)?;
    for attempt in 1..=SET_ATTEMPTS {
      let (config, etag) = self.serve_config_with(startup)?;
      let configured = crate::tailscale::parse_serve_config(&config)?;
      for route in routes {
        if configured.uses_port(route.https_port) {
          return Err(PublishError::Failed(format!(
            "HTTPS port {} is already configured in Tailscale Serve; choose another with --https",
            route.https_port
          )));
        }
      }
      let body = with_foreground_routes(&config, &session_id, routes)?;
      let response = self.exchange(
        "POST",
        "/localapi/v0/serve-config",
        Some(&etag),
        Some(body.as_bytes()),
        startup,
      )?;
      match response.status {
        200 => {
          if let Some(deadline) = startup.deadline {
            Operation::new(Some(deadline), startup.cancellation).check()?;
          }
          return Ok(Session { stream });
        }
        // Another client changed the config between read and write.
        412 if attempt < SET_ATTEMPTS => {
          startup
            .operation()
            .pause(Duration::from_millis(100 * attempt))?;
        }
        _ => return Err(PublishError::Failed(serve_failure(&response))),
      }
    }

    Err(PublishError::Failed(
      "set Serve config: the config kept changing; try again".to_string(),
    ))
  }

  fn connect(&self, operation: &Operation<'_>) -> Result<UnixStream, PublishError> {
    operation.connect(&self.socket).map_err(|error| {
      PublishError::from(error).context(format_args!(
        "connect to tailscaled at {}",
        self.socket.display()
      ))
    })
  }

  fn exchange(
    &self,
    method: &str,
    path: &str,
    if_match: Option<&str>,
    body: Option<&[u8]>,
    startup: Startup<'_>,
  ) -> Result<Response, PublishError> {
    let operation = startup.operation();
    let mut stream = self.connect(&operation)?;
    let mut request = Vec::with_capacity(256 + body.map_or(0, <[u8]>::len));
    write!(
      request,
      "{method} {path} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n"
    )
    .and_then(|()| match if_match {
      Some(etag) => write!(request, "If-Match: {etag}\r\n"),
      None => Ok(()),
    })
    .and_then(|()| match body {
      Some(body) => write!(
        request,
        "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        body.len()
      )
      .map(|()| request.extend_from_slice(body)),
      None => request.write_all(b"\r\n"),
    })
    .map_err(|error| PublishError::Failed(error.to_string()))?;
    operation
      .write_all(&mut stream, &request)
      .map_err(|error| PublishError::from(error).context(format_args!("{method} {path}")))?;
    drop(request);
    let raw = operation
      .read_to_end(&mut stream, MAX_RESPONSE_BYTES)
      .map_err(|error| PublishError::from(error).context(format_args!("{method} {path}")))?;
    let response = parse_response(raw)
      .map_err(|error| PublishError::Failed(format!("{method} {path}: {error}")))?;
    operation.check()?;
    Ok(response)
  }

  /// Starts an IPN bus watch and returns the stream plus its session ID.
  fn watch(&self, startup: Startup<'_>) -> Result<(UnixStream, String), PublishError> {
    let operation = startup.operation();
    let mut stream = self.connect(&operation)?;
    // Connection: close makes an error answer end the stream; a 200
    // watch stays open for as long as the session lives.
    let request = format!(
      "GET /localapi/v0/watch-ipn-bus?mask={WATCH_MASK} HTTP/1.1\r\n\
       Host: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
    );
    operation
      .write_all(&mut stream, request.as_bytes())
      .map_err(|error| PublishError::from(error).context("watch tailscaled"))?;
    let mut raw = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let first_line = loop {
      if let Some(line) = first_notify(&raw)? {
        break line;
      }
      let read = operation
        .read(&mut stream, &mut chunk)
        .map_err(|error| PublishError::from(error).context("watch tailscaled"))?;
      if read == 0 {
        let response = parse_response(raw)?;
        return Err(PublishError::Failed(describe_failure(
          &response,
          "watch tailscaled",
        )));
      }
      if raw.len() + read > MAX_RESPONSE_BYTES {
        return Err(PublishError::Failed(
          "watch tailscaled: response too large".to_string(),
        ));
      }
      raw.extend_from_slice(&chunk[..read]);
    };
    let notify: Notify = serde_json::from_slice(&first_line)
      .map_err(|error| format!("parse tailscaled notification: {error}"))?;
    if notify.session_id.is_empty() {
      return Err(PublishError::Failed(
        "tailscaled sent no Serve session ID".to_string(),
      ));
    }
    operation.check()?;
    Ok((stream, notify.session_id))
  }
}

impl Session {
  pub fn fd(&self) -> RawFd {
    self.stream.as_raw_fd()
  }

  /// Discards pending notifications without parsing them. Returns false
  /// once tailscaled ended the session (restart, reset, or config change).
  /// Each call drains at most 64 KiB so a notification flood cannot starve lifetime cancellation.
  pub fn drain(&mut self) -> bool {
    let mut buffer = [0u8; 4096];
    for _ in 0..16 {
      match self.stream.read(&mut buffer) {
        Ok(0) => return false,
        Ok(_) => {}
        Err(error) if error.kind() == ErrorKind::WouldBlock => return true,
        Err(error) if error.kind() == ErrorKind::Interrupted => {}
        Err(_) => return false,
      }
    }
    true
  }
}

/// One route Porthmeus publishes: an HTTPS port on the node, its authority,
/// and the loopback bridge serving it.
#[derive(Clone, Debug)]
pub struct PublishedRoute {
  pub https_port: u16,
  pub authority: String,
  pub bridge_url: String,
}

/// Inserts this session's routes into the config without touching any other
/// field: tailscaled decodes the body into its own struct, so the round trip
/// through a generic value keeps everything it sent.
fn with_foreground_routes(
  config: &str,
  session_id: &str,
  routes: &[PublishedRoute],
) -> Result<String, String> {
  let mut document: serde_json::Value =
    serde_json::from_str(config).map_err(|error| format!("parse Serve config: {error}"))?;
  if document.is_null() {
    document = serde_json::Value::Object(serde_json::Map::new());
  }
  let Some(root) = document.as_object_mut() else {
    return Err("parse Serve config: expected an object".to_string());
  };
  let foreground = root
    .entry("Foreground")
    .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
  if foreground.is_null() {
    *foreground = serde_json::Value::Object(serde_json::Map::new());
  }
  let Some(foreground) = foreground.as_object_mut() else {
    return Err("parse Serve config: Foreground is not an object".to_string());
  };
  let mut tcp = serde_json::Map::new();
  let mut web = serde_json::Map::new();
  for route in routes {
    tcp.insert(
      route.https_port.to_string(),
      serde_json::json!({ "HTTPS": true }),
    );
    web.insert(
      route.authority.clone(),
      serde_json::json!({ "Handlers": { "/": { "Proxy": route.bridge_url } } }),
    );
  }
  foreground.insert(
    session_id.to_string(),
    serde_json::json!({ "TCP": tcp, "Web": web }),
  );
  serde_json::to_string(&document).map_err(|error| format!("encode Serve config: {error}"))
}

fn expect_ok(response: &Response, label: &str) -> Result<(), String> {
  if response.status == 200 {
    Ok(())
  } else {
    Err(describe_failure(response, &format!("read {label}")))
  }
}

fn describe_failure(response: &Response, action: &str) -> String {
  let text = String::from_utf8_lossy(&response.body);
  let text = text.trim();
  if response.status == 403 {
    return format!(
      "{action}: tailscaled denied access ({text}); an administrator can allow it with: \
       sudo tailscale set --operator=$USER"
    );
  }
  format!("{action}: tailscaled answered {} {text}", response.status)
}

/// tailscaled's answer to a write it reserves for root: the whole config is
/// checked, so one route only root may set, even another service's, refuses
/// Porthmeus's own route. Wording unchanged since the rule appeared in 1.106.
const ROOT_ONLY_REFUSAL: &str = "must be root to serve a path or Unix socket";

/// A refused Serve config write. tailscaled decides; this only says what the
/// caller can do about a root-only route already in the config.
fn serve_failure(response: &Response) -> String {
  if !is_root_only_refusal(response) {
    return describe_failure(response, "set Serve config");
  }
  "set Serve config: tailscaled requires root to submit the whole Serve config while it \
   contains a filesystem-path or Unix-socket route, even when that route belongs to \
   another service; --operator does not grant this permission. Existing routes were left \
   unchanged. Inspect `tailscale serve status --json`; ask the owning service's \
   administrator to expose it over loopback TCP instead, or have an administrator publish \
   Porthmeus's route with the required root privilege. Porthmeus will not remove other \
   services' routes or elevate privileges automatically"
    .to_string()
}

/// tailscaled's refusal of a write it reserves for root.
fn is_root_only_refusal(response: &Response) -> bool {
  response.status == 401 && String::from_utf8_lossy(&response.body).contains(ROOT_ONLY_REFUSAL)
}

fn head_end(raw: &[u8]) -> Option<usize> {
  raw
    .windows(4)
    .position(|window| window == b"\r\n\r\n")
    .map(|position| position + 4)
}

struct Head {
  status: u16,
  chunked: bool,
  etag: Option<String>,
}

fn parse_head(head: &[u8]) -> Result<Head, String> {
  let text = std::str::from_utf8(head).map_err(|_| "invalid response head".to_string())?;
  let mut lines = text.split("\r\n");
  let status = lines
    .next()
    .and_then(|line| line.split(' ').nth(1))
    .and_then(|code| code.parse().ok())
    .ok_or("invalid response status")?;
  let mut chunked = false;
  let mut etag = None;
  for line in lines {
    let Some((name, value)) = line.split_once(':') else {
      continue;
    };
    let value = value.trim();
    if name.eq_ignore_ascii_case("transfer-encoding") {
      chunked = value.eq_ignore_ascii_case("chunked");
    } else if name.eq_ignore_ascii_case("etag") {
      etag = Some(value.to_string());
    }
  }
  Ok(Head {
    status,
    chunked,
    etag,
  })
}

fn parse_response(mut raw: Vec<u8>) -> Result<Response, String> {
  let end = head_end(&raw).ok_or("truncated response")?;
  let head = parse_head(&raw[..end])?;
  let body = if head.chunked {
    let (decoded, _) = decode_chunks(&raw[end..])?;
    decoded
  } else {
    raw.drain(..end);
    raw
  };
  Ok(Response {
    status: head.status,
    etag: head.etag,
    body,
  })
}

/// Decodes complete chunks; returns the payload and whether the terminating
/// zero-size chunk was seen.
fn decode_chunks(mut data: &[u8]) -> Result<(Vec<u8>, bool), String> {
  let mut payload = Vec::with_capacity(data.len());
  loop {
    let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
      return Ok((payload, false));
    };
    let size_text = std::str::from_utf8(&data[..line_end]).map_err(|_| "invalid chunk size")?;
    let size_text = size_text.split(';').next().unwrap_or_default().trim();
    let size = usize::from_str_radix(size_text, 16).map_err(|_| "invalid chunk size")?;
    if size == 0 {
      return Ok((payload, true));
    }
    let start = line_end + 2;
    let Some(stop) = start.checked_add(size) else {
      return Err("invalid chunk size".to_string());
    };
    if data.len() < stop + 2 {
      return Ok((payload, false));
    }
    payload.extend_from_slice(&data[start..stop]);
    data = &data[stop + 2..];
  }
}

/// The first newline-terminated JSON notification of a watch response, once
/// it has fully arrived. Non-200 answers are reported as errors by the caller
/// after the server closes the connection.
fn first_notify(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
  let Some(end) = head_end(raw) else {
    return Ok(None);
  };
  let head = parse_head(&raw[..end])?;
  if head.status != 200 {
    return Ok(None);
  }
  let payload = if head.chunked {
    decode_chunks(&raw[end..])?.0
  } else {
    raw[end..].to_vec()
  };
  Ok(
    payload
      .iter()
      .position(|byte| *byte == b'\n')
      .map(|newline| payload[..newline].to_vec()),
  )
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::HashMap;
  use std::os::unix::fs::DirBuilderExt;
  use std::os::unix::net::UnixListener;
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::mpsc::{self, Receiver};
  use std::sync::LazyLock;
  use std::sync::{Arc, Barrier, Mutex};
  use std::thread::{self, JoinHandle};

  static NEXT: AtomicU64 = AtomicU64::new(0);
  const LIMIT: Duration = Duration::from_secs(3);
  const ROOT_ROUTES: &str = concat!(
    r#"{
        "TCP": {
            "7297": { "TCPForward": "unix:/run/rex/serve.sock" },
            "9000": { "HTTPS": true }
        },
        "Web": {
            "node.ts.net:7297": { "Handlers": { "/": { "Proxy": "unix:/run/rex/serve.sock" } } },
            "node.ts.net:9000": { "Handlers": { "/": { "Path": "/srv/files" } } }
        },
        "AllowFunnel": { "node.ts.net:7297": false },
        "Foreground": {
            "root-owner": {
                "TCP": { "9443": { "HTTPS": true } },
                "Web": { "node.ts.net:9443": { "Handlers": { "/": { "Path": "/srv/root" } } } }
            }
        },
        "Services": {
            "svc:rex": {
                "TCP": { "443": { "HTTPS": true } },
                "Web": { "rex:443": { "Handlers": { "/": { "#,
    r#""Proxy": "unix:/run/rex/service.sock" } } } }
            }
        }
    }"#
  );

  enum Writes {
    Accept,
    Reject(u16),
    ConflictOnce,
  }

  #[derive(Clone, Copy, Debug, PartialEq, Eq)]
  enum Stage {
    Status,
    Watch,
    Get,
    Post,
  }

  #[derive(Clone, Copy)]
  enum Replies {
    Normal,
    Hold(Stage),
    Drip(Stage),
  }

  struct State {
    config: Vec<u8>,
    version: u64,
    writes: Writes,
    submitted: Vec<serde_json::Value>,
  }

  struct FakeApi {
    api: LocalApi,
    state: Arc<Mutex<State>>,
    closed: Receiver<()>,
    arrived: Receiver<Stage>,
    server: Option<JoinHandle<()>>,
    directory: PathBuf,
  }

  struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
  }

  fn read_request(stream: &mut UnixStream) -> Request {
    stream
      .set_nonblocking(true)
      .expect("nonblocking fixture socket");
    let operation = Operation::new(Some(Instant::now() + LIMIT), Cancellation::None);
    let mut head = Vec::new();
    let mut byte = [0];
    while !head.ends_with(b"\r\n\r\n") {
      assert!(head.len() < MAX_RESPONSE_BYTES, "request head too large");
      assert_eq!(operation.read(stream, &mut byte).expect("request head"), 1);
      head.push(byte[0]);
    }
    let head = std::str::from_utf8(&head).expect("request head UTF-8");
    let mut lines = head.lines();
    let line = lines.next().expect("request line");
    let mut words = line.split_ascii_whitespace();
    let method = words.next().expect("method").to_string();
    let path = words.next().expect("path").to_string();
    let mut headers = HashMap::new();
    for line in lines {
      if line.is_empty() {
        break;
      }
      let (name, value) = line.split_once(':').expect("header field");
      headers.insert(name.to_ascii_lowercase(), value.trim().to_string());
    }
    let length = headers
      .get("content-length")
      .map(|value| value.parse::<usize>().expect("content length"))
      .unwrap_or(0);
    assert!(length <= MAX_RESPONSE_BYTES, "request body too large");
    let mut body = vec![0; length];
    let mut received = 0;
    while received < body.len() {
      let read = operation
        .read(stream, &mut body[received..])
        .expect("request body");
      assert_ne!(read, 0, "request body ended early");
      received += read;
    }
    Request {
      method,
      path,
      headers,
      body,
    }
  }

  fn respond(
    stream: &mut UnixStream,
    status: u16,
    etag: u64,
    body: &[u8],
    replies: Replies,
    stage: Stage,
  ) {
    let operation = Operation::new(Some(Instant::now() + LIMIT), Cancellation::None);
    if matches!(replies, Replies::Hold(held) if held == stage) {
      wait_for_close(stream);
      return;
    }
    let head = format!(
      "HTTP/1.1 {status} Fixture\r\nETag: \"{etag}\"\r\n\
       Content-Length: {}\r\nConnection: close\r\n\r\n",
      body.len()
    );
    let mut remaining = head.as_bytes();
    if matches!(replies, Replies::Drip(dripped) if dripped == stage) {
      for byte in &head.as_bytes()[..20] {
        match operation.write_all(stream, &[*byte]) {
          Ok(()) => {}
          Err(SocketError::Io(error))
            if matches!(
              error.kind(),
              ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
            ) =>
          {
            return;
          }
          Err(error) => panic!("write dripped response: {error}"),
        }
        if operation
          .wait(
            stream.as_raw_fd(),
            libc::POLLIN,
            Instant::now() + Duration::from_millis(80),
          )
          .expect("drip cadence")
        {
          let mut input = [0];
          match operation.read(stream, &mut input) {
            Ok(0) => {}
            // Canceling with unread response bytes can reset this exchange instead of EOF.
            Err(SocketError::Io(error)) if error.kind() == ErrorKind::ConnectionReset => {}
            other => panic!("drip client did not disconnect: {other:?}"),
          }
          return;
        }
      }
      remaining = &head.as_bytes()[20..];
    }
    operation
      .write_all(stream, remaining)
      .expect("response head");
    operation.write_all(stream, body).expect("response body");
  }

  fn wait_for_close(stream: &mut UnixStream) {
    let mut byte = [0];
    let operation = Operation::new(Some(Instant::now() + LIMIT), Cancellation::None);
    assert_eq!(operation.read(stream, &mut byte).expect("client closes"), 0);
  }

  fn concurrent_route() -> serde_json::Value {
    serde_json::json!({
        "TCP": { "9555": { "HTTPS": true } },
        "Web": { "node.ts.net:9555": { "Handlers": { "/": { "Path": "/srv/concurrent" } } } }
    })
  }

  impl FakeApi {
    fn new(writes: Writes) -> Self {
      Self::with_replies(writes, Replies::Normal)
    }

    fn with_replies(writes: Writes, replies: Replies) -> Self {
      let directory = std::env::temp_dir().join(format!(
        "pm-api-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
      ));
      std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .expect("private fixture directory");
      let socket = directory.join("api.sock");
      let listener = UnixListener::bind(&socket).expect("fake LocalAPI");
      let state = Arc::new(Mutex::new(State {
        config: ROOT_ROUTES.as_bytes().to_vec(),
        version: 1,
        writes,
        submitted: Vec::new(),
      }));
      let shared = Arc::clone(&state);
      let (closed_tx, closed) = mpsc::channel();
      let (arrived_tx, arrived) = mpsc::channel();
      let server = thread::spawn(move || {
        let mut watches = Vec::new();
        let mut next_session = 0;
        for stream in listener.incoming() {
          let mut stream = stream.expect("accept LocalAPI connection");
          let request = read_request(&mut stream);
          if request.method == "STOP" {
            break;
          }
          assert_eq!(request.headers["host"], "local-tailscaled.sock");
          match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/localapi/v0/status?peers=false") => {
              let _ = arrived_tx.send(Stage::Status);
              let body = concat!(
                r#"{"BackendState":"Running","Self":{"DNSName":"node.ts.net.","#,
                r#""Capabilities":["https"]}}"#
              );
              respond(&mut stream, 200, 1, body.as_bytes(), replies, Stage::Status);
            }
            ("GET", path) if path.starts_with("/localapi/v0/watch-ipn-bus?") => {
              let _ = arrived_tx.send(Stage::Watch);
              if matches!(replies, Replies::Hold(Stage::Watch)) {
                wait_for_close(&mut stream);
                let _ = closed_tx.send(());
                continue;
              }
              next_session += 1;
              let session = format!("fixture-{next_session}");
              let initial = format!(
                "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n{{\"SessionID\":\"{session}\"}}\n"
              );
              Operation::new(Some(Instant::now() + LIMIT), Cancellation::None)
                .write_all(&mut stream, initial.as_bytes())
                .expect("initial notification");
              let shared = Arc::clone(&shared);
              let closed_tx = closed_tx.clone();
              watches.push(thread::spawn(move || {
                wait_for_close(&mut stream);
                let mut state = shared.lock().expect("fixture state");
                let mut config: serde_json::Value =
                  serde_json::from_slice(&state.config).expect("Serve JSON");
                // Model tailscaled's session-scoped cleanup, not a client reset.
                if let Some(foreground) = config["Foreground"].as_object_mut() {
                  if foreground.remove(&session).is_some() {
                    state.config = serde_json::to_vec(&config).expect("Serve JSON");
                    state.version += 1;
                  }
                }
                drop(state);
                let _ = closed_tx.send(());
              }));
            }
            ("GET", "/localapi/v0/serve-config") => {
              let (version, config) = {
                let state = shared.lock().expect("fixture state");
                (state.version, state.config.clone())
              };
              let _ = arrived_tx.send(Stage::Get);
              respond(&mut stream, 200, version, &config, replies, Stage::Get);
            }
            ("POST", "/localapi/v0/serve-config") => {
              let mut state = shared.lock().expect("fixture state");
              state
                .submitted
                .push(serde_json::from_slice(&request.body).expect("submitted Serve JSON"));
              let status = match state.writes {
                Writes::Reject(status) => status,
                Writes::ConflictOnce => {
                  let mut config: serde_json::Value =
                    serde_json::from_slice(&state.config).expect("Serve JSON");
                  config["Foreground"]["concurrent-owner"] = concurrent_route();
                  state.config = serde_json::to_vec(&config).expect("Serve JSON");
                  state.version += 1;
                  state.writes = Writes::Accept;
                  412
                }
                Writes::Accept => {
                  if request.headers.get("if-match") != Some(&format!("\"{}\"", state.version)) {
                    412
                  } else {
                    state.config = request.body;
                    state.version += 1;
                    200
                  }
                }
              };
              let body: &[u8] = match status {
                401 => ROOT_ONLY_REFUSAL.as_bytes(),
                403 => b"serve config denied",
                412 => b"etag mismatch",
                200 => b"",
                _ => panic!("unexpected fixture status"),
              };
              let version = state.version;
              drop(state);
              let _ = arrived_tx.send(Stage::Post);
              respond(&mut stream, status, version, body, replies, Stage::Post);
            }
            _ => panic!("unexpected LocalAPI request"),
          }
        }
        for watch in watches {
          watch.join().expect("watch cleanup");
        }
      });
      Self {
        api: LocalApi { socket },
        state,
        closed,
        arrived,
        server: Some(server),
        directory,
      }
    }

    fn config(&self) -> serde_json::Value {
      serde_json::from_slice(&self.state.lock().expect("fixture state").config).expect("Serve JSON")
    }

    fn wait_for(&self, expected: Stage) {
      loop {
        if self.arrived.recv_timeout(LIMIT).expect("request arrival") == expected {
          return;
        }
      }
    }

    fn closed(&self, count: usize) {
      for _ in 0..count {
        self.closed.recv_timeout(LIMIT).expect("session cleanup");
      }
    }
  }

  impl Drop for FakeApi {
    fn drop(&mut self) {
      let operation = Operation::new(None, Cancellation::None);
      if let Ok(mut stream) = operation.connect(&self.api.socket) {
        let _ = operation.write_all(&mut stream, b"STOP / HTTP/1.1\r\n\r\n");
      }
      let result = self.server.take().expect("fixture server").join();
      let _ = std::fs::remove_dir_all(&self.directory);
      if !thread::panicking() {
        result.expect("fake LocalAPI server");
      }
    }
  }

  fn route(port: u16) -> PublishedRoute {
    PublishedRoute {
      https_port: port,
      authority: format!("node.ts.net:{port}"),
      bridge_url: format!("http://127.0.0.1:{port}"),
    }
  }

  fn root_routes() -> serde_json::Value {
    serde_json::from_str(ROOT_ROUTES).expect("fixture JSON")
  }

  static EVENTS: LazyLock<Events> = LazyLock::new(|| Events::install(&[]).expect("signal events"));

  #[test]
  fn startup_deadline_bounds_held_watch_get_and_post_and_closes_session() {
    for stage in [Stage::Watch, Stage::Get, Stage::Post] {
      let fake = FakeApi::with_replies(Writes::Accept, Replies::Hold(stage));
      let started = Instant::now();
      let result = fake.api.open_route_until(
        &[route(8443)],
        started + Duration::from_millis(200),
        &EVENTS,
      );
      assert!(matches!(result, Err(PublishError::TimedOut)));
      assert!(
        started.elapsed() < Duration::from_secs(1),
        "{stage:?} ignored the startup deadline"
      );
      fake.wait_for(stage);
      fake.closed(1);
      assert_eq!(
        fake.config(),
        root_routes(),
        "timeout retains every other owner"
      );
      let state = fake.state.lock().expect("fixture state");
      if stage != Stage::Post {
        assert_eq!(state.config, ROOT_ROUTES.as_bytes(), "no config write");
        assert_eq!(state.version, 1, "read-only failure leaves ETag unchanged");
        assert!(state.submitted.is_empty());
      } else {
        assert_eq!(state.submitted.len(), 1, "no destructive timeout retry");
      }
    }
  }

  #[test]
  fn drip_response_cannot_extend_deadline_or_publish_a_late_success() {
    for stage in [Stage::Get, Stage::Post] {
      let fake = FakeApi::with_replies(Writes::Accept, Replies::Drip(stage));
      let started = Instant::now();
      let result = fake.api.open_route_until(
        &[route(8443)],
        started + Duration::from_millis(200),
        &EVENTS,
      );
      assert!(matches!(result, Err(PublishError::TimedOut)));
      assert!(
        started.elapsed() < Duration::from_secs(1),
        "partial response reads must not restart the deadline"
      );
      fake.wait_for(stage);
      fake.closed(1);
      assert_eq!(
        fake.config(),
        root_routes(),
        "late publication is cleaned up"
      );
    }
  }

  #[test]
  fn etag_retry_wait_uses_the_original_startup_deadline() {
    let fake = FakeApi::new(Writes::ConflictOnce);
    let result = fake.api.open_route_until(
      &[route(8443)],
      Instant::now() + Duration::from_millis(50),
      &EVENTS,
    );
    assert!(matches!(result, Err(PublishError::TimedOut)));
    fake.closed(1);
    let mut expected = root_routes();
    expected["Foreground"]["concurrent-owner"] = concurrent_route();
    assert_eq!(fake.config(), expected, "conflicting writer is preserved");
    assert_eq!(
      fake.state.lock().expect("fixture state").submitted.len(),
      1,
      "deadline expiry never starts another POST"
    );
  }

  #[test]
  fn cancelled_publication_leaves_signal_for_runner() {
    const CHILD: &str = "PORTHMEUS_LOCALAPI_SIGNAL_FIXTURE";
    if std::env::var_os(CHILD).is_none() {
      let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
        .args([
          "--exact",
          "localapi::tests::cancelled_publication_leaves_signal_for_runner",
          "--nocapture",
        ])
        .env(CHILD, "1")
        .output()
        .expect("isolated signal fixture");
      assert!(
        output.status.success(),
        "signal fixture failed:\n{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
      );
      return;
    }
    let events = &*EVENTS;
    for stage in [Stage::Watch, Stage::Get, Stage::Post] {
      let fake = FakeApi::with_replies(Writes::Accept, Replies::Hold(stage));
      let api = &fake.api;
      let result = thread::scope(|scope| {
        let publication = scope.spawn(move || {
          api.open_route_until(
            &[route(8443)],
            Instant::now() + Duration::from_secs(2),
            events,
          )
        });
        fake.wait_for(stage);
        assert_eq!(unsafe { libc::kill(libc::getpid(), libc::SIGTERM) }, 0);
        publication.join().expect("publisher")
      });
      assert!(matches!(
        result,
        Err(PublishError::Interrupted(libc::SIGTERM))
      ));
      assert_eq!(events.peek_signal(), Some(libc::SIGTERM));
      assert_eq!(events.take_signal(), Some(libc::SIGTERM));
      fake.closed(1);
      assert_eq!(
        fake.config(),
        root_routes(),
        "cancellation retains other owners"
      );
    }
  }

  #[cfg(target_os = "linux")]
  #[test]
  fn full_unix_backlog_does_not_block_past_startup_deadline() {
    let fake = FakeApi::new(Writes::Accept);
    let path = fake.directory.join("full.sock");
    let listener = UnixListener::bind(&path).expect("backlogged listener");
    assert_eq!(unsafe { libc::listen(listener.as_raw_fd(), 0) }, 0);
    let _queued = UnixStream::connect(&path).expect("fill the backlog");
    let api = LocalApi { socket: path };
    let started = Instant::now();
    let result = api.open_route_until(
      &[route(8443)],
      started + Duration::from_millis(100),
      &EVENTS,
    );
    assert!(matches!(result, Err(PublishError::TimedOut)));
    assert!(started.elapsed() < Duration::from_secs(1));
  }

  #[test]
  fn blocked_write_observes_one_absolute_operation_deadline() {
    let (mut writer, _held_reader) = UnixStream::pair().expect("socket pair");
    writer.set_nonblocking(true).expect("nonblocking writer");
    let operation = Operation::new(
      Some(Instant::now() + Duration::from_millis(100)),
      Cancellation::Signals(&EVENTS),
    );
    let body = vec![0; 1024 * 1024];
    assert!(matches!(
      operation.write_all(&mut writer, &body),
      Err(SocketError::TimedOut)
    ));
  }

  #[test]
  fn success_and_cleanup_preserve_root_owned_routes() {
    let fake = FakeApi::new(Writes::Accept);
    let session = fake.api.open_route(&[route(8443)]).expect("published");
    let mut published = fake.config();
    let own = published["Foreground"]
      .as_object_mut()
      .expect("foreground routes")
      .remove("fixture-1")
      .expect("published session");
    assert_eq!(own["TCP"]["8443"]["HTTPS"], true);
    assert_eq!(
      published,
      root_routes(),
      "all unrelated fields are unchanged"
    );
    drop(session);
    fake.closed(1);
    assert_eq!(fake.config(), root_routes(), "only this session is removed");
    assert_eq!(fake.state.lock().expect("fixture state").submitted.len(), 1);
  }

  #[test]
  fn permission_failure_preserves_root_owned_bytes_without_retry() {
    for status in [401, 403] {
      let fake = FakeApi::new(Writes::Reject(status));
      let error = fake
        .api
        .open_route(&[route(8443)])
        .err()
        .expect("permission failure");
      if status == 401 {
        assert!(error.contains("--operator does not grant this permission"));
        assert!(error.contains("Existing routes were left unchanged"));
        assert!(error.contains("tailscale serve status --json"));
        assert!(error.contains("loopback TCP"));
      } else {
        assert!(error.contains("denied access"));
      }
      fake.closed(1);
      let state = fake.state.lock().expect("fixture state");
      assert_eq!(state.config, ROOT_ROUTES.as_bytes(), "no live write");
      assert_eq!(state.submitted.len(), 1, "permission failures never retry");
      let mut attempted = state.submitted[0].clone();
      attempted["Foreground"]
        .as_object_mut()
        .expect("foreground routes")
        .remove("fixture-1");
      assert_eq!(attempted, root_routes(), "no stripped-route submission");
    }
  }

  #[test]
  fn occupied_port_preserves_root_owned_bytes_without_writing() {
    let fake = FakeApi::new(Writes::Accept);
    let error = fake
      .api
      .open_route(&[route(7297)])
      .err()
      .expect("occupied root-owned route");
    assert!(error.contains("already configured"));
    fake.closed(1);
    let state = fake.state.lock().expect("fixture state");
    assert_eq!(state.config, ROOT_ROUTES.as_bytes());
    assert!(
      state.submitted.is_empty(),
      "conflicts never submit a config"
    );
  }

  #[test]
  fn etag_retry_preserves_concurrent_root_owned_routes() {
    let fake = FakeApi::new(Writes::ConflictOnce);
    let session = fake.api.open_route(&[route(8443)]).expect("retried");
    let mut expected = root_routes();
    expected["Foreground"]["concurrent-owner"] = concurrent_route();
    let mut published = fake.config();
    published["Foreground"]
      .as_object_mut()
      .expect("foreground routes")
      .remove("fixture-1")
      .expect("published session");
    assert_eq!(published, expected, "retry uses fresh config");
    {
      let state = fake.state.lock().expect("fixture state");
      assert_eq!(state.submitted.len(), 2, "one conditional retry");
      for submitted in &state.submitted {
        assert_eq!(submitted["TCP"], expected["TCP"]);
        assert_eq!(submitted["Web"], expected["Web"]);
        assert_eq!(submitted["Services"], expected["Services"]);
        assert_eq!(
          submitted["Foreground"]["root-owner"],
          expected["Foreground"]["root-owner"]
        );
      }
    }
    drop(session);
    fake.closed(1);
    assert_eq!(fake.config(), expected, "cleanup retains concurrent owner");
  }

  #[test]
  fn concurrent_session_cleanup_preserves_other_sessions_and_root_routes() {
    let fake = FakeApi::new(Writes::Accept);
    let first = fake.api.open_route(&[route(8443)]).expect("first session");
    let second = fake.api.open_route(&[route(8444)]).expect("second session");
    let survivor = fake.api.open_route(&[route(8445)]).expect("third session");
    let mut expected = fake.config();
    let foreground = expected["Foreground"]
      .as_object_mut()
      .expect("foreground routes");
    foreground.remove("fixture-1");
    foreground.remove("fixture-2");
    let barrier = Barrier::new(2);
    thread::scope(|scope| {
      scope.spawn(|| {
        barrier.wait();
        drop(first);
      });
      scope.spawn(|| {
        barrier.wait();
        drop(second);
      });
    });
    fake.closed(2);
    assert_eq!(fake.config(), expected, "other session remains published");
    drop(survivor);
    fake.closed(1);
    assert_eq!(fake.config(), root_routes(), "root-owned routes survive");
    assert_eq!(
      fake.state.lock().expect("fixture state").submitted.len(),
      3,
      "cleanup never posts a stale config"
    );
  }

  #[test]
  fn recognizes_the_root_only_refusal() {
    let refusal = Response {
      status: 401,
      etag: None,
      body: b"must be root to serve a path or Unix socket".to_vec(),
    };
    assert!(is_root_only_refusal(&refusal));
    let other = Response {
      status: 401,
      etag: None,
      body: b"something else".to_vec(),
    };
    assert!(!is_root_only_refusal(&other));
    let forbidden = Response {
      status: 403,
      etag: None,
      body: b"must be root to serve a path or Unix socket".to_vec(),
    };
    assert!(!is_root_only_refusal(&forbidden));
  }

  fn publisher_request(dns: &str, routes: serde_json::Value) -> Vec<u8> {
    let mut bytes = serde_json::to_vec(&serde_json::json!({
      "version": 1,
      "dns_name": dns,
      "timeout_ms": 2000,
      "routes": routes,
    }))
    .unwrap();
    bytes.push(b'\n');
    bytes
  }

  fn publisher_pipe() -> (std::fs::File, std::fs::File) {
    use std::os::fd::FromRawFd;
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    for fd in fds {
      assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
        0
      );
    }
    unsafe {
      (
        std::fs::File::from_raw_fd(fds[0]),
        std::fs::File::from_raw_fd(fds[1]),
      )
    }
  }

  #[test]
  fn delegated_root_validation_and_wrong_dns_never_mutate_serve() {
    for frame in [
      publisher_request(
        "other.ts.net",
        serde_json::json!([
          {"https_port": 5173, "bridge_port": 30001}
        ]),
      ),
      publisher_request(
        "node.ts.net",
        serde_json::json!([
          {"https_port": 5173, "bridge_port": 30001},
          {"https_port": 443, "bridge_port": 30002}
        ]),
      ),
      publisher_request(
        "node.ts.net",
        serde_json::json!([
          {"https_port": 5173, "bridge_port": 30001, "path": "/srv/private"}
        ]),
      ),
    ] {
      let fake = FakeApi::new(Writes::Accept);
      let (mut input, mut lease) = publisher_pipe();
      let (mut response, mut output) = publisher_pipe();
      lease.write_all(&frame).unwrap();
      let socket = fake.api.socket.clone();
      let result = crate::publisher::serve(&mut input, &mut output, || Some(LocalApi { socket }));
      assert!(matches!(result, Err(PublishError::Failed(_))));
      drop(output);
      let mut bytes = Vec::new();
      response.read_to_end(&mut bytes).unwrap();
      assert!(
        bytes.is_empty(),
        "failed request never acknowledges readiness"
      );
      assert_eq!(fake.config(), root_routes());
      assert!(fake.state.lock().unwrap().submitted.is_empty());
    }
  }

  #[test]
  fn delegated_operational_io_keeps_data_after_the_frame_visible_to_lease_polling() {
    let fake = FakeApi::new(Writes::Accept);
    let (input, mut lease) = publisher_pipe();
    let (mut response, output) = publisher_pipe();
    let mut frame = publisher_request(
      "node.ts.net",
      serde_json::json!([{"https_port": 5173, "bridge_port": 30001}]),
    );
    assert_eq!(frame.pop(), Some(b'\n'));
    assert!(frame.len() < 1023);
    frame.resize(1023, b' ');
    frame.push(b'\n');
    frame.extend_from_slice(b"unexpected lease bytes");
    lease.write_all(&frame).unwrap();
    // Use the entry point's real descriptor constructor, not a fixture-only IO type.
    // Stdin's read-ahead would swallow this suffix while read_frame receives only 1024 bytes.
    let (mut operational_input, mut operational_output) =
      crate::publisher::operational_io(input.as_raw_fd(), output.as_raw_fd()).unwrap();
    drop(input);
    drop(output);
    let socket = fake.api.socket.clone();
    let result = crate::publisher::serve(&mut operational_input, &mut operational_output, || {
      Some(LocalApi { socket })
    });
    assert!(matches!(result, Err(PublishError::Failed(_))));
    assert_eq!(fake.config(), root_routes());
    assert!(fake.state.lock().unwrap().submitted.is_empty());
    drop(operational_output);
    let mut bytes = Vec::new();
    response.read_to_end(&mut bytes).unwrap();
    assert!(
      bytes.is_empty(),
      "unexpected lease data cannot acknowledge publication"
    );
  }

  #[test]
  fn delegated_root_lease_cleanup_preserves_protected_and_racing_routes() {
    for extra_input in [false, true] {
      let fake = FakeApi::new(Writes::ConflictOnce);
      let (mut input, mut lease) = publisher_pipe();
      let (mut response, mut output) = publisher_pipe();
      lease
        .write_all(&publisher_request(
          "node.ts.net",
          serde_json::json!([
            {"https_port": 5173, "bridge_port": 30001},
            {"https_port": 9229, "bridge_port": 30002}
          ]),
        ))
        .unwrap();
      let socket = fake.api.socket.clone();
      let root = thread::spawn(move || {
        crate::publisher::serve(&mut input, &mut output, || Some(LocalApi { socket }))
      });
      use std::io::BufRead;
      let mut ready = String::new();
      std::io::BufReader::new(&mut response)
        .read_line(&mut ready)
        .unwrap();
      assert_eq!(
        serde_json::from_str::<serde_json::Value>(&ready).unwrap(),
        serde_json::json!({"status": "ready"})
      );
      let mut expected = root_routes();
      expected["Foreground"]["concurrent-owner"] = concurrent_route();
      let mut configured = fake.config();
      let own = configured["Foreground"]
        .as_object_mut()
        .unwrap()
        .remove("fixture-1")
        .unwrap();
      assert_eq!(
        own["Web"]["node.ts.net:5173"]["Handlers"]["/"]["Proxy"],
        "http://127.0.0.1:30001"
      );
      assert_eq!(own["TCP"]["9229"]["HTTPS"], true);
      assert_eq!(configured, expected);
      if extra_input {
        lease.write_all(b"unexpected input").unwrap();
      } else {
        drop(lease);
      }
      assert!(root.join().unwrap().is_ok());
      fake.closed(1);
      assert_eq!(
        fake.config(),
        expected,
        "only delegated foreground routes are removed"
      );
      let mut quiet = Vec::new();
      response.read_to_end(&mut quiet).unwrap();
      assert!(quiet.is_empty(), "stdout stays quiet after readiness");
    }
  }

  #[test]
  fn delegated_parent_eof_cancels_status_watch_get_post_and_drips_promptly() {
    for replies in [
      Replies::Hold(Stage::Status),
      Replies::Hold(Stage::Watch),
      Replies::Hold(Stage::Get),
      Replies::Hold(Stage::Post),
      Replies::Drip(Stage::Get),
      Replies::Drip(Stage::Post),
    ] {
      let stage = match replies {
        Replies::Hold(stage) | Replies::Drip(stage) => stage,
        Replies::Normal => unreachable!(),
      };
      let fake = FakeApi::with_replies(Writes::Accept, replies);
      let (mut input, mut lease) = publisher_pipe();
      let (_response, mut output) = publisher_pipe();
      lease
        .write_all(&publisher_request(
          "node.ts.net",
          serde_json::json!([
            {"https_port": 5173, "bridge_port": 30001}
          ]),
        ))
        .unwrap();
      let socket = fake.api.socket.clone();
      let root = thread::spawn(move || {
        crate::publisher::serve(&mut input, &mut output, || Some(LocalApi { socket }))
      });
      fake.wait_for(stage);
      let cancelled = Instant::now();
      drop(lease);
      assert!(matches!(root.join().unwrap(), Err(PublishError::Failed(_))));
      assert!(
        cancelled.elapsed() < Duration::from_secs(1),
        "lease cancels blocked IO"
      );
      if stage != Stage::Status {
        fake.closed(1);
      }
      assert_eq!(
        fake.config(),
        root_routes(),
        "late success cannot retain a route"
      );
    }
  }
}
