//! Filesystem-authenticated control of this user's own live supervisors.
use crate::cli::{self, Config, Entry, TargetUrl};
use crate::registry::Route;
use crate::socket::{Cancellation, Error as SocketError, Operation};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsFd, AsRawFd, FromRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{mpsc, Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

const INTERNAL: &str = "--porthmeus-managed";
const LOGGER: &str = "--porthmeus-log";
const LOG_LIMIT: usize = 64 * 1024;
const REQUEST_LIMIT: usize = 256;
const SCHEMA_VERSION: u8 = 1;
static MANAGED_ID: OnceLock<String> = OnceLock::new();

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Session {
  pub session_id: String,
  pub cwd: PathBuf,
  pub command: Vec<String>,
  pub primary_route: Option<Route>,
  pub helper_routes: Vec<Route>,
  pub log_path: Option<PathBuf>,
  #[serde(skip)]
  pub(crate) identity: Vec<u8>,
  #[serde(skip)]
  target: Option<TargetUrl>,
  #[serde(skip)]
  termination: Option<crate::runner::RunOutcome>,
}

enum Readiness {
  Ready,
  WaitingForRoute,
  WaitingForTarget,
}

impl Session {
  fn readiness(&self) -> Readiness {
    match self.primary_route.as_ref() {
      None => Readiness::WaitingForRoute,
      Some(_) if self.target.as_ref().map_or(true, target_ready) => Readiness::Ready,
      Some(_) => Readiness::WaitingForTarget,
    }
  }
}

fn target_ready(target: &TargetUrl) -> bool {
  let authority = format!("{}:{}", target.host, target.port);
  let Ok(backend) = crate::proxy::Backend::resolve(&authority) else {
    return false;
  };
  let timeout = Duration::from_millis(100);
  let Ok(mut stream) = backend.connect(timeout) else {
    return false;
  };
  if stream.set_read_timeout(Some(timeout)).is_err()
    || stream.set_write_timeout(Some(timeout)).is_err()
  {
    return false;
  }
  let request = format!("GET / HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\n\r\n");
  let mut status = [0u8; 12];
  stream.write_all(request.as_bytes()).is_ok()
    && stream.read_exact(&mut status).is_ok()
    && (status.starts_with(b"HTTP/1.0 ") || status.starts_with(b"HTTP/1.1 "))
    && status[9..].iter().all(u8::is_ascii_digit)
}

#[derive(Serialize)]
struct Sessions {
  schema_version: u8,
  sessions: Vec<Session>,
}

#[derive(Serialize)]
struct MachineError<'a> {
  schema_version: u8,
  error: ErrorBody<'a>,
}

#[derive(Serialize)]
struct ErrorBody<'a> {
  code: &'a str,
  message: &'a str,
  logs: &'a str,
}

pub(crate) fn private_directory(prefix: &str) -> Result<PathBuf, String> {
  let uid = unsafe { libc::geteuid() };
  let base = std::env::var_os("XDG_RUNTIME_DIR")
    .map(PathBuf::from)
    .unwrap_or_else(std::env::temp_dir);
  let base = std::fs::canonicalize(base)
    .map_err(|error| format!("resolve session state directory: {error}"))?;
  let intended = base.join(format!("{prefix}-{uid}"));
  // Darwin's sockaddr_un is shorter than Linux's. Keep the complete socket
  // path under 104 bytes, including long macOS TMPDIR and caller runtime dirs.
  let directory = if prefix == "porthmeus-control" && intended.as_os_str().as_bytes().len() > 64 {
    PathBuf::from("/tmp").join(format!(
      "{prefix}-{uid}-{}",
      state_key(intended.as_os_str().as_bytes())
    ))
  } else {
    intended
  };
  match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
    Ok(()) => {}
    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
    Err(error) => return Err(format!("create private session directory: {error}")),
  }
  let metadata = std::fs::symlink_metadata(&directory).map_err(|error| error.to_string())?;
  if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
    return Err(format!(
      "session directory must be private and owned by this user: {}",
      directory.display()
    ));
  }
  Ok(directory)
}

pub(crate) fn state_key(bytes: &[u8]) -> String {
  let hash = bytes.iter().fold(0xcbf29ce484222325u64, |hash, byte| {
    (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
  });
  format!("{hash:016x}")
}

pub(crate) fn check_private_file(file: &File) -> Result<(), String> {
  let metadata = file.metadata().map_err(|error| error.to_string())?;
  if !metadata.is_file()
    || metadata.uid() != unsafe { libc::geteuid() }
    || metadata.mode() & 0o077 != 0
    || metadata.nlink() != 1
  {
    return Err("session state must be a private, singly linked regular file".into());
  }
  Ok(())
}

fn capture_metadata(file: &File) -> Result<std::fs::Metadata, String> {
  let metadata = file.metadata().map_err(|error| error.to_string())?;
  // A retained capture may already be unlinked; state-file names may not.
  if !metadata.is_file()
    || metadata.uid() != unsafe { libc::geteuid() }
    || metadata.mode() & 0o077 != 0
    || metadata.nlink() > 1
  {
    return Err("managed capture must be a private regular file without extra links".into());
  }
  Ok(metadata)
}

fn remove_original_log(file: &File, path: &Path) -> Result<(), String> {
  let original = capture_metadata(file)?;
  let current = match std::fs::symlink_metadata(path) {
    Ok(metadata) => metadata,
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
    Err(error) => return Err(error.to_string()),
  };
  if (current.dev(), current.ino()) != (original.dev(), original.ino()) {
    return Ok(());
  }
  if !current.is_file()
    || current.uid() != unsafe { libc::geteuid() }
    || current.mode() & 0o077 != 0
    || current.nlink() != 1
  {
    return Err("managed capture metadata changed before cleanup".into());
  }
  std::fs::remove_file(path).map_err(|error| error.to_string())
}

fn reclaim_finished_capture(file: &File, path: &Path) -> Result<bool, Failure> {
  // The caller has observed its retained helper exit. A collector can only
  // fork after acquiring this lease, and retains it until its own exit.
  if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
    let error = std::io::Error::last_os_error();
    return if error.kind() == std::io::ErrorKind::WouldBlock {
      Ok(false)
    } else {
      Err(Failure::state(error))
    };
  }
  remove_original_log(file, path).map_err(Failure::state)?;
  Ok(true)
}

fn valid_id(id: &str) -> bool {
  id.len() == 32
    && id
      .bytes()
      .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
}

fn new_id() -> Result<String, String> {
  let mut random = [0u8; 16];
  File::open("/dev/urandom")
    .and_then(|mut file| file.read_exact(&mut random))
    .map_err(|error| format!("generate session identity: {error}"))?;
  Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

fn is_private_socket(metadata: &std::fs::Metadata) -> bool {
  metadata.uid() == unsafe { libc::geteuid() }
    && metadata.file_type().is_socket()
    && metadata.mode() & 0o077 == 0
    && metadata.nlink() == 1
}

fn retire_socket(path: &Path, identity: (u64, u64)) -> std::io::Result<()> {
  let metadata = match std::fs::symlink_metadata(path) {
    Ok(metadata) => metadata,
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
    Err(error) => return Err(error),
  };
  if !is_private_socket(&metadata) || (metadata.dev(), metadata.ino()) != identity {
    return Err(std::io::Error::new(
      std::io::ErrorKind::PermissionDenied,
      "control endpoint changed before retirement",
    ));
  }
  match std::fs::remove_file(path) {
    Ok(()) => Ok(()),
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
    Err(error) => Err(error),
  }
}

pub(crate) struct Owner {
  session: Arc<Mutex<Session>>,
  path: PathBuf,
  socket_identity: (u64, u64),
  worker: Option<(UnixStream, std::thread::JoinHandle<()>)>,
}

impl Owner {
  pub(crate) fn start(
    config: &Config,
    identity: &crate::session::Identity,
  ) -> Result<Self, String> {
    let directory = private_directory("porthmeus-control")?;
    let id = match MANAGED_ID.get() {
      Some(id) => id.clone(),
      None => new_id()?,
    };
    let path = directory.join(format!("{id}.sock"));
    let listener = UnixListener::bind(&path)
      .map_err(|error| format!("open private control endpoint: {error}"))?;
    // The containing directory is private; socket permissions are private too.
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
      .map_err(|error| error.to_string())?;
    let metadata = std::fs::symlink_metadata(&path).map_err(|error| error.to_string())?;
    if !is_private_socket(&metadata) {
      return Err("private control endpoint changed during creation".into());
    }
    let socket_identity = (metadata.dev(), metadata.ino());
    let session = Arc::new(Mutex::new(Session {
      session_id: id.clone(),
      cwd: identity.cwd.clone(),
      command: config.command.clone(),
      primary_route: None,
      helper_routes: Vec::new(),
      log_path: MANAGED_ID
        .get()
        .map(|_| directory.join(format!("{id}.log"))),
      identity: identity.bytes.clone(),
      target: config.target.clone(),
      termination: None,
    }));
    let shared = Arc::clone(&session);
    let (completion, lifetime) = UnixStream::pair().map_err(|error| error.to_string())?;
    let thread = std::thread::Builder::new()
      .name("porthmeus-control".into())
      .spawn(move || {
        while let Ok([true, false]) = poll_pair(listener.as_raw_fd(), lifetime.as_raw_fd(), None) {
          let mut stream = match listener.accept() {
            Ok((stream, _)) => stream,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
          };
          let operation = Operation::new(None, Cancellation::Lifetime(lifetime.as_fd()));
          if stream.set_nonblocking(true).is_err() {
            continue;
          }
          let Ok(request) = operation.read_to_end(&mut stream, REQUEST_LIMIT) else {
            continue;
          };
          if request == format!("inspect {id}").as_bytes() {
            let response = {
              let Ok(record) = shared.lock() else { break };
              let mut response = Vec::new();
              if serde_json::to_writer(
                &mut response,
                &(
                  &record.identity,
                  &record.target,
                  &record.termination,
                  &*record,
                ),
              )
              .is_err()
              {
                continue;
              }
              response
            };
            let _ = operation.write_all(&mut stream, &response);
          } else if request == format!("stop {id}").as_bytes() {
            terminate_self(&mut stream, &operation);
          }
        }
      })
      .map_err(|error| format!("start control endpoint: {error}"))?;
    Ok(Self {
      worker: Some((completion, thread)),
      session,
      path,
      socket_identity,
    })
  }

  pub(crate) fn publish(&self, routes: &[Route]) -> Result<(), String> {
    let mut session = self
      .session
      .lock()
      .map_err(|_| "session control unavailable")?;
    session.primary_route = routes.first().cloned();
    session.helper_routes = routes.get(1..).unwrap_or_default().to_vec();
    Ok(())
  }

  pub(crate) fn finish(&self, outcome: crate::runner::RunOutcome) -> Result<(), String> {
    self
      .session
      .lock()
      .map_err(|_| "session control unavailable".to_string())?
      .termination = Some(outcome);
    Ok(())
  }
}

fn terminate_self(stream: &mut UnixStream, operation: &Operation<'_>) {
  // The endpoint is created just before runner installs its signal handlers.
  // Do not deliver a default-action SIGTERM in that tiny startup window.
  for _ in 0..100 {
    let mut disposition: libc::sigaction = unsafe { std::mem::zeroed() };
    let installed =
      unsafe { libc::sigaction(libc::SIGTERM, std::ptr::null(), &mut disposition) == 0 };
    if installed && !matches!(disposition.sa_sigaction, libc::SIG_DFL | libc::SIG_IGN) {
      let _ = operation.write_all(stream, b"stopping");
      // Only our own supervisor, never a PID read from disk or a request.
      unsafe {
        libc::kill(libc::getpid(), libc::SIGTERM);
      }
      return;
    }
    std::thread::sleep(Duration::from_millis(5));
  }
}

impl Drop for Owner {
  fn drop(&mut self) {
    // Namespace removal must precede cancellation: a connected client can
    // otherwise observe EOF while the still-present path disproves shutdown.
    let _ = retire_socket(&self.path, self.socket_identity);
    if let Some((completion, thread)) = self.worker.take() {
      drop(completion);
      let _ = thread.join();
    }
  }
}

#[derive(Debug, PartialEq, Eq)]
enum FailureKind {
  Usage,
  State,
  Control,
  ControlTimedOut,
  ClosedTransport,
  ClosedSession(String),
  Missing,
  Startup,
  StartupTimeout,
  Terminated {
    session_id: String,
    outcome: crate::runner::RunOutcome,
  },
  StopTimeout,
  Legacy,
}

impl FailureKind {
  fn wire(&self) -> (i32, &'static str) {
    match self {
      Self::Usage => (2, "usage"),
      Self::State => (1, "state_unavailable"),
      Self::Control | Self::ControlTimedOut | Self::ClosedTransport | Self::ClosedSession(_) => {
        (1, "control_unavailable")
      }
      Self::Missing => (3, "not_found"),
      Self::Startup
      | Self::Terminated {
        outcome: crate::runner::RunOutcome::Exited(_),
        ..
      } => (1, "startup_failed"),
      Self::StartupTimeout
      | Self::Terminated {
        outcome: crate::runner::RunOutcome::TimedOut,
        ..
      } => (4, "startup_timeout"),
      Self::StopTimeout => (4, "stop_timeout"),
      Self::Legacy => (1, "legacy_session"),
    }
  }
}

#[derive(Debug)]
pub(crate) struct Failure {
  kind: FailureKind,
  message: String,
}

impl std::fmt::Display for Failure {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    formatter.write_str(&self.message)
  }
}

impl Failure {
  fn new(kind: FailureKind, message: impl Into<String>) -> Self {
    Self {
      kind,
      message: message.into(),
    }
  }

  fn state(error: impl std::fmt::Display) -> Self {
    Self::new(FailureKind::State, error.to_string())
  }

  fn control(error: impl std::fmt::Display) -> Self {
    Self::new(FailureKind::Control, error.to_string())
  }

  fn stop_timeout() -> Self {
    Self::new(
      FailureKind::StopTimeout,
      "session cleanup did not finish before deadline",
    )
  }

  fn transport(error: SocketError) -> Self {
    let kind = match &error {
      SocketError::Io(error)
        if matches!(
          error.kind(),
          std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::NotConnected
            | std::io::ErrorKind::UnexpectedEof
        ) =>
      {
        FailureKind::ClosedTransport
      }
      SocketError::TimedOut => FailureKind::ControlTimedOut,
      SocketError::Io(_) | SocketError::Interrupted(_) => FailureKind::Control,
    };
    Self::new(kind, error.to_string())
  }

  fn startup(error: impl std::fmt::Display) -> Self {
    Self::new(FailureKind::Startup, error.to_string())
  }

  fn terminated(session_id: String, outcome: crate::runner::RunOutcome) -> Self {
    Self::new(
      FailureKind::Terminated {
        session_id,
        outcome,
      },
      "supervisor exited before route readiness",
    )
  }

  fn report(self, json: bool, log: Option<&mut File>) -> i32 {
    let (exit_code, code) = self.kind.wire();
    let logs = log.map(log_tail).unwrap_or_default();
    if json {
      emit_json(&MachineError {
        schema_version: SCHEMA_VERSION,
        error: ErrorBody {
          code,
          message: &self.message,
          logs: &logs,
        },
      });
    } else {
      eprintln!("porthmeus: {self}");
      if !logs.is_empty() {
        eprintln!("{logs}");
      }
    }
    exit_code
  }
}

fn emit_json(value: &impl Serialize) {
  let _ = serde_json::to_writer(std::io::stdout(), value);
  println!();
}

fn request(path: &Path, text: &str, deadline: Option<Instant>) -> Result<Option<Vec<u8>>, Failure> {
  let metadata = match std::fs::symlink_metadata(path) {
    Ok(metadata) => metadata,
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
    Err(error) => return Err(Failure::control(error)),
  };
  if !is_private_socket(&metadata) {
    return Err(Failure::control("untrusted control endpoint"));
  }
  let operation = Operation::new(deadline, Cancellation::None);
  let mut stream = match operation.connect(path) {
    Ok(stream) => stream,
    Err(SocketError::Io(error))
      if matches!(
        error.kind(),
        std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
      ) =>
    {
      // Generation IDs never rebound: a refused owned socket is stale,
      // including foreground owners killed before Drop could unlink it.
      retire_socket(path, (metadata.dev(), metadata.ino())).map_err(Failure::control)?;
      return Ok(None);
    }
    Err(error) => return Err(Failure::transport(error)),
  };
  operation
    .write_all(&mut stream, text.as_bytes())
    .map_err(Failure::transport)?;
  stream
    .shutdown(std::net::Shutdown::Write)
    .map_err(|error| Failure::transport(SocketError::Io(error)))?;
  operation
    .read_to_end(&mut stream, 1024 * 1024)
    .map(Some)
    .map_err(Failure::transport)
}

fn inspect(path: &Path, id: &str, deadline: Option<Instant>) -> Result<Option<Session>, Failure> {
  let Some(body) = request(path, &format!("inspect {id}"), deadline).map_err(|mut failure| {
    if failure.kind == FailureKind::ClosedTransport {
      failure.kind = FailureKind::ClosedSession(id.to_owned());
    }
    failure
  })?
  else {
    return Ok(None);
  };
  let (identity, target, termination, mut session): (
    Vec<u8>,
    Option<TargetUrl>,
    Option<crate::runner::RunOutcome>,
    Session,
  ) = serde_json::from_slice(&body).map_err(|error| {
    if body.is_empty() {
      Failure::new(FailureKind::ClosedSession(id.to_owned()), error.to_string())
    } else {
      Failure::control(error)
    }
  })?;
  if session.session_id != id {
    return Err(Failure::control("control endpoint identity mismatch"));
  }
  session.identity = identity;
  session.target = target;
  session.termination = termination;
  Ok(Some(session))
}

pub(crate) fn sessions(deadline: Option<Instant>) -> Result<Vec<Session>, Failure> {
  let directory = private_directory("porthmeus-control").map_err(Failure::state)?;
  let mut sessions = Vec::new();
  for entry in std::fs::read_dir(directory).map_err(Failure::state)? {
    let entry = entry.map_err(Failure::state)?;
    let name = entry.file_name();
    let Some(id) = name
      .to_str()
      .and_then(|name| name.strip_suffix(".sock"))
      .filter(|id| valid_id(id))
    else {
      continue;
    };
    if let Some(session) = inspect(&entry.path(), id, deadline)? {
      sessions.push(session);
    }
  }
  sessions.sort_by(|left, right| left.session_id.cmp(&right.session_id));
  Ok(sessions)
}

fn matching_session(
  identity: &crate::session::Identity,
  deadline: Instant,
) -> Result<Option<Session>, Failure> {
  Ok(
    sessions(Some(deadline))?
      .into_iter()
      .find(|session| session.identity == identity.bytes),
  )
}

#[derive(Serialize)]
struct Started {
  schema_version: u8,
  reused: bool,
  session: Session,
}

impl Started {
  fn report(self, json: bool) -> i32 {
    if json {
      emit_json(&self);
    } else if let Some(route) = &self.session.primary_route {
      println!("{}", route.url);
      eprintln!(
        "porthmeus: session {}{}",
        self.session.session_id,
        if self.reused { " (reused)" } else { "" }
      );
    }
    0
  }
}

/// Dispatch machine-facing commands before the foreground runner.
pub fn run(args: Vec<String>) -> i32 {
  if args.first().map(String::as_str) == Some(INTERNAL) {
    return managed(&args[1..]);
  }
  if args.first().map(String::as_str) == Some(LOGGER) {
    return logger(&args[1..]);
  }
  let entry = match cli::parse_entry(&args) {
    Ok(entry) => entry,
    Err(error) => return Failure::new(FailureKind::Usage, error.message).report(error.json, None),
  };
  match entry {
    Entry::Foreground => crate::runner::run(args),
    Entry::Help => {
      print!("{}", cli::usage_text());
      0
    }
    Entry::Skill => {
      print!("{}", include_str!("../skills/porthmeus/SKILL.md"));
      0
    }
    Entry::List { json, port } => match sessions(None) {
      Ok(mut records) => {
        if let Some(port) = port {
          records.retain(|record| {
            record
              .primary_route
              .iter()
              .chain(&record.helper_routes)
              .any(|route| route.local_port == port)
          });
        }
        if json {
          emit_json(&Sessions {
            schema_version: SCHEMA_VERSION,
            sessions: records,
          });
        } else {
          for record in records {
            println!(
              "{}\t{}\t{}",
              record.session_id,
              record
                .primary_route
                .as_ref()
                .map_or("starting", |route| route.url.as_str()),
              record.cwd.display()
            );
          }
        }
        0
      }
      Err(error) => error.report(json, None),
    },
    Entry::Start { config, args, json } => {
      let mut log = None;
      match start(config, &args, &mut log) {
        Ok(started) => started.report(json),
        Err(error) => error.report(json, log.as_mut()),
      }
    }
    Entry::Stop { id, json } => stop(&id, json),
  }
}

pub(crate) fn stop_session(id: &str) -> Result<(), Failure> {
  if !valid_id(id) {
    return Err(Failure::new(
      FailureKind::Usage,
      "session id must be 32 lowercase hexadecimal characters",
    ));
  }
  let directory = private_directory("porthmeus-control").map_err(Failure::state)?;
  let path = directory.join(format!("{id}.sock"));
  let deadline = Instant::now() + Duration::from_secs(10);
  request_stop(&path, id, deadline)?;
  wait_for_cleanup(&path, id, deadline, CleanupProof::Namespace)
}

fn request_stop(path: &Path, id: &str, deadline: Instant) -> Result<(), Failure> {
  let response = request(path, &format!("stop {id}"), Some(deadline))?
    .ok_or_else(|| Failure::new(FailureKind::Missing, "owned session is missing or stale"))?;
  if response != b"stopping" {
    return Err(Failure::control("session could not accept a graceful stop"));
  }
  Ok(())
}

fn closing_endpoint_gone(failure: &Failure, id: &str, path: &Path) -> Result<bool, Failure> {
  if !matches!(&failure.kind, FailureKind::ClosedSession(peer) if peer == id) {
    return Ok(false);
  }
  match std::fs::symlink_metadata(path) {
    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
    Ok(_) => Ok(false),
    Err(error) => Err(Failure::control(error)),
  }
}

fn endpoint_pending(path: &Path, id: &str, deadline: Instant) -> Result<bool, Failure> {
  match inspect(path, id, Some(deadline)) {
    Ok(session) => Ok(session.is_some()),
    Err(failure) => {
      if failure.kind == FailureKind::ControlTimedOut && Instant::now() >= deadline {
        return Err(Failure::stop_timeout());
      }
      if closing_endpoint_gone(&failure, id, path)? {
        Ok(false)
      } else {
        Err(failure)
      }
    }
  }
}

enum CleanupProof<'a> {
  Namespace,
  Spawned {
    process: &'a mut ManagedProcess,
    log: &'a File,
  },
}

impl CleanupProof<'_> {
  fn capture_pending(&mut self, path: &Path) -> Result<bool, Failure> {
    match self {
      Self::Namespace => path.try_exists().map_err(Failure::state),
      Self::Spawned { process, log } => {
        if process.try_wait().map_err(Failure::control)?.is_none() {
          return Ok(true);
        }
        reclaim_finished_capture(log, path).map(|finished| !finished)
      }
    }
  }
}

fn wait_for_cleanup(
  path: &Path,
  id: &str,
  deadline: Instant,
  mut proof: CleanupProof<'_>,
) -> Result<(), Failure> {
  let log = path.with_extension("log");
  while endpoint_pending(path, id, deadline)? || proof.capture_pending(&log)? {
    if Instant::now() >= deadline {
      return Err(Failure::stop_timeout());
    }
    std::thread::sleep(Duration::from_millis(25));
  }
  Ok(())
}

fn stop(id: &str, json: bool) -> i32 {
  if let Err(error) = stop_session(id) {
    return error.report(json, None);
  }
  if json {
    #[derive(Serialize)]
    struct Stopped<'a> {
      schema_version: u8,
      session_id: &'a str,
      stopped: bool,
    }
    emit_json(&Stopped {
      schema_version: SCHEMA_VERSION,
      session_id: id,
      stopped: true,
    });
  } else {
    println!("Stopped {id}");
  }
  0
}

fn log_tail(file: &mut File) -> String {
  let mut bytes = Vec::new();
  if let Err(error) = file
    .rewind()
    .and_then(|()| file.take(LOG_LIMIT as u64).read_to_end(&mut bytes))
  {
    return format!("read managed log: {error}");
  }
  String::from_utf8(bytes)
    .unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned())
}

enum Startup {
  Existing(String),
  Spawned { id: String, process: ManagedProcess },
}

#[derive(Debug)]
struct Candidate {
  session: Session,
  reused: bool,
}

fn helper_outcome(status: ExitStatus) -> crate::runner::RunOutcome {
  match status.code() {
    Some(0) => crate::runner::RunOutcome::Exited(0),
    Some(4) => crate::runner::RunOutcome::TimedOut,
    _ => crate::runner::RunOutcome::Exited(1),
  }
}

struct ManagedProcess {
  child: Child,
  observer: Option<ExitObserver>,
}

impl ManagedProcess {
  fn new(child: Child) -> Self {
    Self {
      child,
      observer: None,
    }
  }

  fn try_wait(&mut self) -> std::io::Result<Option<ExitStatus>> {
    match self.observer.take() {
      Some(observer) => self.finish_observation(observer, Instant::now()),
      None => self.child.try_wait(),
    }
  }

  fn wait_until(&mut self, deadline: Instant) -> std::io::Result<Option<ExitStatus>> {
    let observer = match self.observer.take() {
      Some(observer) => observer,
      None => {
        if let Some(status) = self.child.try_wait()? {
          return Ok(Some(status));
        }
        ExitObserver::start(self.child.id())?
      }
    };
    self.finish_observation(observer, deadline)
  }

  fn finish_observation(
    &mut self,
    observer: ExitObserver,
    deadline: Instant,
  ) -> std::io::Result<Option<ExitStatus>> {
    if observer.wait_until(deadline)? {
      self.child.wait().map(Some)
    } else {
      self.observer = Some(observer);
      Ok(None)
    }
  }

  fn cancel_until(&mut self, deadline: Instant) -> std::io::Result<bool> {
    if self.try_wait()?.is_some() {
      return Ok(true);
    }
    self.child.kill()?;
    Ok(self.wait_until(deadline)?.is_some())
  }
}

struct ExitObserver {
  completion: mpsc::Receiver<std::io::Result<()>>,
}

impl ExitObserver {
  fn start(pid: u32) -> std::io::Result<Self> {
    let (completed, completion) = mpsc::channel();
    drop(
      std::thread::Builder::new()
        .name("p-start-exit".into())
        .spawn(move || {
          let result = loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            if unsafe { libc::waitid(libc::P_PID, pid, &mut info, libc::WEXITED | libc::WNOWAIT) }
              == 0
            {
              break Ok(());
            }
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
              break Err(error);
            }
          };
          // This is the last action: receipt proves the observer cannot use this
          // PID again. Only ManagedProcess's retained Child ever reaps it.
          let _ = completed.send(result);
        })?,
    );
    Ok(Self { completion })
  }

  fn wait_until(&self, deadline: Instant) -> std::io::Result<bool> {
    match self
      .completion
      .recv_timeout(deadline.saturating_duration_since(Instant::now()))
    {
      Ok(result) => result.map(|()| true),
      Err(mpsc::RecvTimeoutError::Timeout) => Ok(false),
      Err(mpsc::RecvTimeoutError::Disconnected) => Err(std::io::Error::other(
        "exit observer ended without a result",
      )),
    }
  }
}

fn starting_session(session: Session) -> Result<Session, Failure> {
  match session.termination {
    Some(outcome) => Err(Failure::terminated(session.session_id, outcome)),
    None => Ok(session),
  }
}

impl Startup {
  fn observe(
    &mut self,
    identity: &crate::session::Identity,
    directory: &Path,
    deadline: Instant,
  ) -> Result<Option<Candidate>, Failure> {
    let observation = match self {
      Self::Existing(id) => inspect(&directory.join(format!("{id}.sock")), id, Some(deadline)),
      Self::Spawned { .. } => matching_session(identity, deadline),
    };
    self.observed(observation, identity, directory, deadline)
  }

  fn observed(
    &mut self,
    observation: Result<Option<Session>, Failure>,
    identity: &crate::session::Identity,
    directory: &Path,
    deadline: Instant,
  ) -> Result<Option<Candidate>, Failure> {
    match self {
      Self::Existing(id) => {
        let session = observation?
          .ok_or_else(|| Failure::terminated(id.clone(), crate::runner::RunOutcome::Exited(1)))?;
        self.candidate(session, None).map(Some)
      }
      Self::Spawned { id, process } => {
        let outcome = process
          .try_wait()
          .map_err(Failure::startup)?
          .map(helper_outcome);
        match observation {
          // A different live winner, including an unpublished foreground owner,
          // is not governed by the losing helper's private exit status.
          Ok(Some(session)) => self.candidate(session, outcome).map(Some),
          Ok(None) => match outcome {
            Some(crate::runner::RunOutcome::Exited(0))
              if identity.owned().map_err(Failure::state)? =>
            {
              Ok(None)
            }
            Some(outcome) => Err(Failure::terminated(id.clone(), outcome)),
            None => Ok(None),
          },
          Err(failure) => Err(self.resolve_disconnection(failure, outcome, directory, deadline)),
        }
      }
    }
  }

  fn candidate(
    &self,
    session: Session,
    outcome: Option<crate::runner::RunOutcome>,
  ) -> Result<Candidate, Failure> {
    let reused = match self {
      Self::Existing(_) => true,
      Self::Spawned { id, .. } => *id != session.session_id,
    };
    if !reused {
      if let Some(outcome) = outcome {
        return Err(Failure::terminated(session.session_id, outcome));
      }
    }
    Ok(Candidate {
      session: starting_session(session)?,
      reused,
    })
  }

  fn resolve_disconnection(
    &mut self,
    mut failure: Failure,
    outcome: Option<crate::runner::RunOutcome>,
    directory: &Path,
    deadline: Instant,
  ) -> Failure {
    let Self::Spawned { id, process } = self else {
      return failure;
    };
    match closing_endpoint_gone(&failure, id, &directory.join(format!("{id}.sock"))) {
      Ok(true) => {}
      Ok(false) => return failure,
      Err(error) => return error,
    }
    if let Some(outcome) = outcome {
      return Failure::terminated(id.clone(), outcome);
    }
    if Instant::now() >= deadline {
      return failure;
    }
    match process.wait_until(deadline) {
      Ok(Some(status)) => Failure::terminated(id.clone(), helper_outcome(status)),
      // Retain the observer with its Child. Active cleanup may cancel the child,
      // but cannot reap until that same observer acknowledges completion.
      Ok(None) => failure,
      Err(error) => {
        failure
          .message
          .push_str(&format!("; observe supervisor exit: {error}"));
        failure
      }
    }
  }

  fn cleanup(&mut self, failure: &Failure, log: &File) -> Result<(), Failure> {
    if let Self::Spawned { id, process } = self {
      let directory = private_directory("porthmeus-control").map_err(Failure::state)?;
      return cleanup_spawned(id, process, failure, &directory, log);
    }
    Ok(())
  }
}

fn cleanup_spawned(
  id: &str,
  process: &mut ManagedProcess,
  failure: &Failure,
  directory: &Path,
  log: &File,
) -> Result<(), Failure> {
  let deadline = Instant::now() + Duration::from_secs(10);
  let path = directory.join(format!("{id}.sock"));
  if matches!(&failure.kind, FailureKind::Terminated { session_id, .. } if session_id == id) {
    // Only this generation's terminal event proves its cleanup already began.
    // Stopping it again can race shutdown and conceal the authoritative error.
    return wait_for_cleanup(&path, id, deadline, CleanupProof::Spawned { process, log });
  }
  match request_stop(&path, id, deadline) {
    Ok(()) => wait_for_cleanup(&path, id, deadline, CleanupProof::Spawned { process, log }),
    Err(error) if error.kind == FailureKind::Missing => {
      // Absence is not completion: this precise retained helper may not yet
      // have created Owner. Its cancellation status never replaces the error.
      if !process.cancel_until(deadline).map_err(Failure::control)? {
        return Err(Failure::stop_timeout());
      }
      wait_for_cleanup(&path, id, deadline, CleanupProof::Spawned { process, log })
    }
    Err(error) => Err(error),
  }
}

fn await_ready(
  startup: &mut Startup,
  mut first: Option<Session>,
  identity: &crate::session::Identity,
  directory: &Path,
  deadline: Instant,
  log: &mut Option<File>,
) -> Result<Started, Failure> {
  // Both an absent endpoint and an unpublished route get this settlement
  // window. A published route waiting for its target keeps the earlier bound.
  let waiting_for_route = (
    deadline + Duration::from_secs(5),
    "route readiness deadline exceeded",
  );
  loop {
    let observation = match first.take() {
      Some(session) => Some(startup.candidate(session, None)?),
      None => startup.observe(identity, directory, waiting_for_route.0)?,
    };
    let (expires, message) = match observation {
      Some(Candidate { session, reused }) => {
        let waiting = match session.readiness() {
          Readiness::Ready => {
            return Ok(Started {
              schema_version: SCHEMA_VERSION,
              reused,
              session,
            });
          }
          Readiness::WaitingForRoute => waiting_for_route,
          Readiness::WaitingForTarget => (
            deadline,
            "session did not become ready before startup deadline",
          ),
        };
        if log.is_none() && session.log_path.is_some() {
          let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join(format!("{}.log", session.session_id)))
            .map_err(Failure::state)?;
          check_private_file(&file).map_err(Failure::state)?;
          *log = Some(file);
        }
        waiting
      }
      None => waiting_for_route,
    };
    if Instant::now() >= expires {
      return Err(Failure::new(FailureKind::StartupTimeout, message));
    }
    std::thread::sleep(Duration::from_millis(25));
  }
}

fn start(config: Config, args: &[String], log: &mut Option<File>) -> Result<Started, Failure> {
  let identity = crate::session::Identity::new(&config).map_err(Failure::state)?;
  let directory = private_directory("porthmeus-control").map_err(Failure::state)?;
  // Serialize launch decisions, not running sessions. Foreground owners
  // arbitrate on the original lifetime lock in SessionLock::acquire.
  let launch = OpenOptions::new()
    .read(true)
    .write(true)
    .create(true)
    .truncate(false)
    .mode(0o600)
    .custom_flags(libc::O_NOFOLLOW)
    .open(directory.join(format!("{}.launch", identity.key())))
    .map_err(Failure::state)?;
  check_private_file(&launch).map_err(Failure::state)?;
  let deadline = Instant::now() + config.timeout * 2;
  while unsafe { libc::flock(launch.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
    let error = std::io::Error::last_os_error();
    if error.kind() != std::io::ErrorKind::WouldBlock {
      return Err(Failure::state(error));
    }
    if Instant::now() >= deadline + Duration::from_secs(5) {
      return Err(Failure::new(
        FailureKind::StartupTimeout,
        "another launch did not become ready before deadline",
      ));
    }
    std::thread::sleep(Duration::from_millis(25));
  }
  if let Some(session) = matching_session(&identity, deadline + Duration::from_secs(5))? {
    let mut startup = Startup::Existing(session.session_id.clone());
    return await_ready(
      &mut startup,
      Some(session),
      &identity,
      &directory,
      deadline,
      log,
    );
  }
  if !config.command.is_empty() {
    let legacy = crate::registry::existing_command(&config.command.join(" "), &identity.cwd);
    if !legacy.is_empty() {
      let urls = legacy
        .iter()
        .map(|route| route.url.as_str())
        .collect::<Vec<_>>()
        .join(", ");
      return Err(Failure::new(
        FailureKind::Legacy,
        format!(
          "legacy session already publishes {urls}; restart its original foreground \
           Porthmeus normally to obtain an exact-argv, controllable session; \
           no server was started"
        ),
      ));
    }
  }
  let executable = std::env::current_exe().map_err(Failure::startup)?;
  let id = new_id().map_err(Failure::state)?;
  let log_path = directory.join(format!("{id}.log"));
  let retained = OpenOptions::new()
    .read(true)
    .write(true)
    .create_new(true)
    .mode(0o600)
    .custom_flags(libc::O_NOFOLLOW)
    .open(&log_path)
    .map_err(Failure::state)?;
  let lease = (|| {
    // Keep the reporting FD while cleanup borrows the original capture.
    *log = Some(retained.try_clone().map_err(Failure::state)?);
    let lease = OpenOptions::new()
      .read(true)
      .write(true)
      .custom_flags(libc::O_NOFOLLOW)
      .open(&log_path)
      .map_err(Failure::state)?;
    let original = capture_metadata(&retained).map_err(Failure::state)?;
    let opened = capture_metadata(&lease).map_err(Failure::state)?;
    if (opened.dev(), opened.ino()) != (original.dev(), original.ino()) {
      return Err(Failure::state("managed capture was replaced before launch"));
    }
    Ok(lease)
  })();
  let lease = match lease {
    Ok(lease) => lease,
    Err(error) => {
      let _ = remove_original_log(&retained, &log_path);
      return Err(error);
    }
  };
  let mut command = Command::new(executable);
  command
    .arg(INTERNAL)
    .arg(&id)
    .args(args)
    .stdin(Stdio::from(lease))
    .stdout(Stdio::null())
    .stderr(Stdio::null());
  unsafe {
    command.pre_exec(move || {
      if libc::setsid() < 0 {
        return Err(std::io::Error::last_os_error());
      }
      let mut blocked: libc::sigset_t = std::mem::zeroed();
      libc::sigemptyset(&mut blocked);
      libc::sigaddset(&mut blocked, libc::SIGHUP);
      let failure = libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut());
      if failure != 0 {
        return Err(std::io::Error::from_raw_os_error(failure));
      }
      Ok(())
    });
  }
  let child = match command.spawn() {
    Ok(child) => child,
    Err(error) => {
      let _ = remove_original_log(&retained, &log_path);
      return Err(Failure::new(FailureKind::Startup, error.to_string()));
    }
  };
  drop(command);
  let mut startup = Startup::Spawned {
    id,
    process: ManagedProcess::new(child),
  };
  let result = await_ready(&mut startup, None, &identity, &directory, deadline, log);
  if let Err(failure) = &result {
    startup.cleanup(failure, &retained)?;
  }
  result
}

fn managed(args: &[String]) -> i32 {
  let Some(id) = args.first().filter(|id| valid_id(id)) else {
    return 2;
  };
  if MANAGED_ID.set(id.clone()).is_err() {
    return 1;
  }
  let executable = match std::env::current_exe() {
    Ok(executable) => executable,
    Err(_) => return 1,
  };
  let log = match std::io::stdin().as_fd().try_clone_to_owned() {
    Ok(log) => File::from(log),
    Err(_) => return 1,
  };
  if capture_metadata(&log).is_err()
    || unsafe { libc::flock(log.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
  {
    return 1;
  }
  // Only this supervisor owns completion's CLOEXEC writer. App descendants
  // may retain stdout, but cannot delay collector cleanup, even after SIGKILL.
  let (completion, inherited) = match UnixStream::pair() {
    Ok(pair) => pair,
    Err(_) => return 1,
  };
  let inherited_fd = inherited.as_raw_fd();
  let mut command = Command::new(executable);
  command
    .arg(LOGGER)
    .arg(id)
    .arg(inherited_fd.to_string())
    .stdin(Stdio::piped())
    .stdout(Stdio::from(log))
    .stderr(Stdio::null());
  unsafe {
    command.pre_exec(move || {
      if libc::fcntl(inherited.as_raw_fd(), libc::F_SETFD, 0) < 0 {
        return Err(std::io::Error::last_os_error());
      }
      Ok(())
    });
  }
  let mut capture = match command.spawn() {
    Ok(capture) => capture,
    Err(_) => return 1,
  };
  drop(command);
  // The collector alone retains the log lease. Dev descendants get the same
  // closed-input behavior as before, never a capture descriptor or its lease.
  let null = match File::open("/dev/null") {
    Ok(null) => null,
    Err(_) => return 1,
  };
  if unsafe { libc::dup2(null.as_raw_fd(), 0) } < 0 {
    return 1;
  }
  drop(null);
  let Some(output) = capture.stdin.take() else {
    return 1;
  };
  if unsafe { libc::dup2(output.as_raw_fd(), 1) < 0 || libc::dup2(output.as_raw_fd(), 2) < 0 } {
    return 1;
  }
  drop(output);
  let mut outcome = crate::runner::run_with_outcome(args[1..].to_vec());
  let _ = std::io::stdout().flush();
  let _ = std::io::stderr().flush();
  unsafe {
    libc::close(1);
    libc::close(2);
  }
  drop(completion);
  if !matches!(capture.wait(), Ok(status) if status.success())
    && outcome == crate::runner::RunOutcome::Exited(0)
  {
    outcome = crate::runner::RunOutcome::Exited(1);
  }
  // This helper's private status protocol cannot collide with an app exit4.
  // Foreground supervision still returns the app's original status.
  match outcome {
    crate::runner::RunOutcome::Exited(0) => 0,
    crate::runner::RunOutcome::Exited(_) => 1,
    crate::runner::RunOutcome::TimedOut => 4,
  }
}

fn inherited_stream(value: Option<&String>) -> Result<UnixStream, i32> {
  let fd: RawFd = value.ok_or(2)?.parse().map_err(|_| 2)?;
  if fd < 3 {
    return Err(2);
  }
  if unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
    return Err(1);
  }
  Ok(unsafe { UnixStream::from_raw_fd(fd) })
}

fn logger(args: &[String]) -> i32 {
  let Some(id) = args.first().filter(|id| valid_id(id)) else {
    return 2;
  };
  let completion = match inherited_stream(args.get(1)) {
    Ok(completion) => completion,
    Err(code) => return code,
  };
  let directory = match private_directory("porthmeus-control") {
    Ok(directory) => directory,
    Err(_) => return 1,
  };
  let path = directory.join(format!("{id}.log"));
  let mut log = match std::io::stdout().as_fd().try_clone_to_owned() {
    Ok(log) => File::from(log),
    Err(_) => return 1,
  };
  if capture_metadata(&log).is_err() {
    return 1;
  }
  let input = match std::io::stdin().as_fd().try_clone_to_owned() {
    Ok(input) => File::from(input),
    Err(_) => return 1,
  };
  let captured = match capture_logs(input, &mut log, &completion) {
    Ok(CompletedCapture(captured)) => captured,
    Err(_) => return 1,
  };
  // The collector owns capture retirement, not the control endpoint's inode.
  // Owner Drop or guarded stale inspection retires the endpoint.
  let _ = remove_original_log(&log, &path);
  i32::from(captured.is_err())
}

/// This value exists only after independent supervisor completion was observed.
struct CompletedCapture(Result<(), String>);

/// One completion lifetime for both Serve diagnostics and managed session logs.
pub(crate) struct TailCapture {
  worker: Option<(
    UnixStream,
    std::thread::JoinHandle<Result<CompletedCapture, String>>,
  )>,
}

impl TailCapture {
  pub(crate) fn start(output: &File) -> Result<(Self, UnixStream), String> {
    let (reader, writer) = UnixStream::pair().map_err(|error| error.to_string())?;
    let (completion, lifetime) = UnixStream::pair().map_err(|error| error.to_string())?;
    let mut output = output.try_clone().map_err(|error| error.to_string())?;
    let thread = std::thread::Builder::new()
      .name("porthmeus-diagnostics".into())
      .spawn(move || capture_logs(reader, &mut output, &lifetime))
      .map_err(|error| error.to_string())?;
    Ok((
      Self {
        worker: Some((completion, thread)),
      },
      writer,
    ))
  }

  pub(crate) fn finish(&mut self) -> Result<(), String> {
    match self.worker.take() {
      Some((completion, thread)) => {
        drop(completion);
        let CompletedCapture(captured) = thread
          .join()
          .map_err(|_| "diagnostic collector failed".to_string())??;
        captured
      }
      None => Ok(()),
    }
  }
}

impl Drop for TailCapture {
  fn drop(&mut self) {
    let _ = self.finish();
  }
}

fn poll_pair(
  input: RawFd,
  completion: RawFd,
  deadline: Option<Instant>,
) -> Result<[bool; 2], String> {
  crate::signal::poll_with(
    None,
    &[(input, libc::POLLIN), (completion, libc::POLLIN)],
    deadline.map(|deadline| deadline.saturating_duration_since(Instant::now())),
  )
  .map_err(|error| format!("poll supervisor lifetime: {error}"))
}

fn capture_logs(
  input: impl Read + AsRawFd,
  log: &mut File,
  completion: &UnixStream,
) -> Result<CompletedCapture, String> {
  let captured = drain_logs(input, log, completion.as_raw_fd());
  poll_pair(-1, completion.as_raw_fd(), None)?;
  Ok(CompletedCapture(captured))
}

fn drain_logs(
  mut input: impl Read + AsRawFd,
  log: &mut File,
  completion: RawFd,
) -> Result<(), String> {
  let mut tail = VecDeque::with_capacity(LOG_LIMIT);
  let mut buffer = [0u8; 8192];
  let mut drain_deadline = None;
  loop {
    if drain_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
      return Ok(());
    }
    let [readable, completed] = poll_pair(
      input.as_raw_fd(),
      drain_deadline.map_or(completion, |_| -1),
      drain_deadline,
    )?;
    if completed {
      drain_deadline = Some(Instant::now() + Duration::from_millis(200));
    }
    if !readable {
      continue;
    }
    let count = match input.read(&mut buffer) {
      Ok(0) => return Ok(()),
      Ok(count) => count,
      Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
      Err(error) => return Err(format!("read diagnostic output: {error}")),
    };
    let excess = (tail.len() + count).saturating_sub(LOG_LIMIT);
    tail.drain(..excess);
    tail.extend(&buffer[..count]);
    let (first, second) = tail.as_slices();
    log
      .rewind()
      .and_then(|()| log.write_all(first))
      .and_then(|()| log.write_all(second))
      .and_then(|()| log.set_len(tail.len() as u64))
      .map_err(|error| format!("write diagnostic log: {error}"))?;
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::net::{TcpListener, ToSocketAddrs};
  use std::sync::mpsc;

  fn owner_record(path: &Path, worker: (UnixStream, std::thread::JoinHandle<()>)) -> Owner {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    Owner {
      session: Arc::new(Mutex::new(session_record(&new_id().unwrap(), path))),
      path: path.to_owned(),
      socket_identity: (metadata.dev(), metadata.ino()),
      worker: Some(worker),
    }
  }

  #[test]
  fn owner_unlinks_its_endpoint_before_cancelling_a_connected_request() {
    let (_directory, path, listener) = endpoint();
    let (completion, lifetime) = UnixStream::pair().unwrap();
    let (accepted, acceptance) = mpsc::channel();
    let (observed, observation) = mpsc::channel();
    let endpoint = path.clone();
    let worker = std::thread::spawn(move || {
      let mut stream = accept(listener).unwrap();
      accepted.send(()).unwrap();
      let operation = Operation::new(None, Cancellation::Lifetime(lifetime.as_fd()));
      let failure = operation
        .read_to_end(&mut stream, REQUEST_LIMIT)
        .unwrap_err();
      let absent = matches!(
        std::fs::symlink_metadata(endpoint),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
      );
      observed.send((failure, absent)).unwrap();
    });
    let owner = owner_record(&path, (completion, worker));
    let operation = Operation::new(None, Cancellation::None);
    let mut client = operation.connect(&path).unwrap();
    operation.write_all(&mut client, b"inspect ").unwrap();
    acceptance.recv_timeout(Duration::from_secs(2)).unwrap();
    drop(owner);
    let (failure, absent) = observation.recv_timeout(Duration::from_secs(1)).unwrap();
    assert!(
      matches!(&failure, SocketError::Io(error)
        if error.kind() == std::io::ErrorKind::ConnectionAborted),
      "{failure:?}"
    );
    assert!(absent, "request cancellation must not race endpoint unlink");
    match operation.read_to_end(&mut client, 1) {
      Ok(body) => assert!(body.is_empty()),
      Err(error) => {
        let failure = Failure::transport(error);
        assert_eq!(failure.kind, FailureKind::ClosedTransport, "{failure:?}");
      }
    }
  }

  #[test]
  fn an_existing_own_endpoint_cannot_authorize_completion_attribution() {
    let (directory, initial, listener) = endpoint();
    let id = new_id().unwrap();
    let path = initial.with_file_name(format!("{id}.sock"));
    std::fs::rename(initial, &path).unwrap();
    let mut startup = Startup::Spawned {
      id: id.clone(),
      process: gated_helper(None),
    };
    release_helper(&mut startup, 1);
    let Startup::Spawned { process, .. } = &mut startup else {
      unreachable!()
    };
    let outcome = complete_helper(process);
    let server = std::thread::spawn(move || {
      let mut stream = accept(listener).unwrap();
      Operation::new(None, Cancellation::None)
        .read_to_end(&mut stream, REQUEST_LIMIT)
        .unwrap();
      // An unsuccessful unlink leaves precisely this observable state.
    });
    let failure = inspect(&path, &id, None).unwrap_err();
    server.join().unwrap();
    assert!(std::fs::symlink_metadata(&path)
      .unwrap()
      .file_type()
      .is_socket());
    let failure = startup.resolve_disconnection(
      failure,
      Some(outcome),
      &directory.0,
      Instant::now() + Duration::from_secs(1),
    );
    assert_eq!(failure.kind, FailureKind::ClosedSession(id));
    assert_eq!(failure.kind.wire(), (1, "control_unavailable"));
  }

  #[test]
  fn owner_drop_preserves_regular_and_foreign_socket_replacements() {
    for socket in [false, true] {
      let (_directory, path, listener) = endpoint();
      let (completion, mut lifetime) = UnixStream::pair().unwrap();
      let worker = std::thread::spawn(move || {
        let _listener = listener;
        Operation::new(None, Cancellation::None)
          .read_to_end(&mut lifetime, 1)
          .unwrap();
      });
      let owner = owner_record(&path, (completion, worker));
      std::fs::remove_file(&path).unwrap();
      let replacement = if socket {
        Some(UnixListener::bind(&path).unwrap())
      } else {
        std::fs::write(&path, b"replacement").unwrap();
        None
      };
      std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
      let metadata = std::fs::symlink_metadata(&path).unwrap();
      let identity = (metadata.dev(), metadata.ino());
      assert!(retire_socket(&path, owner.socket_identity).is_err());
      drop(owner);
      let metadata = std::fs::symlink_metadata(&path).unwrap();
      assert_eq!((metadata.dev(), metadata.ino()), identity);
      if let Some(listener) = replacement {
        drop(UnixStream::connect(&path).unwrap());
        assert!(
          accept(listener).is_some(),
          "foreign endpoint remains reachable"
        );
      } else {
        assert_eq!(std::fs::read(&path).unwrap(), b"replacement");
      }
    }
  }

  struct Directory(PathBuf);

  impl Drop for Directory {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }

  fn endpoint() -> (Directory, PathBuf, UnixListener) {
    // Keep native Darwin sockaddr_un paths short without changing TMPDIR.
    let directory = PathBuf::from("/tmp").join(format!("p-control-{}", new_id().unwrap()));
    std::fs::DirBuilder::new()
      .mode(0o700)
      .create(&directory)
      .unwrap();
    let path = directory.join("control.sock");
    let listener = UnixListener::bind(&path).unwrap();
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    (Directory(directory), path, listener)
  }

  fn accept(listener: UnixListener) -> Option<UnixStream> {
    let operation = Operation::new(None, Cancellation::None);
    if !operation
      .wait(
        listener.as_raw_fd(),
        libc::POLLIN,
        Instant::now() + Duration::from_secs(3),
      )
      .unwrap()
    {
      return None;
    }
    let (stream, _) = listener.accept().unwrap();
    stream.set_nonblocking(true).unwrap();
    Some(stream)
  }

  fn session_record(id: &str, path: &Path) -> Session {
    Session {
      session_id: id.to_owned(),
      cwd: std::fs::canonicalize(path.parent().unwrap()).unwrap(),
      command: vec![
        "vp".into(),
        "dev".into(),
        "--label".into(),
        "two words".into(),
      ],
      primary_route: None,
      helper_routes: Vec::new(),
      log_path: None,
      identity: vec![1, 2, 3],
      target: None,
      termination: None,
    }
  }

  fn gated_helper(log: Option<&File>) -> ManagedProcess {
    let mut command = Command::new("sh");
    command
      .args([
        "-c",
        "read status; printf child-startup-diagnostic >&2; exit \"$status\"",
      ])
      .stdin(Stdio::piped())
      .stdout(Stdio::null())
      .stderr(log.map_or_else(Stdio::null, |file| Stdio::from(file.try_clone().unwrap())));
    ManagedProcess::new(command.spawn().unwrap())
  }

  fn complete_helper(process: &mut ManagedProcess) -> crate::runner::RunOutcome {
    helper_outcome(
      process
        .wait_until(Instant::now() + Duration::from_secs(2))
        .unwrap()
        .unwrap(),
    )
  }

  fn release_helper(startup: &mut Startup, status: u8) {
    let Startup::Spawned { process, .. } = startup else {
      panic!("owned helper")
    };
    writeln!(process.child.stdin.take().unwrap(), "{status}").unwrap();
  }

  fn closing_endpoint(path: &Path, id: &str, listener: UnixListener) -> Failure {
    let endpoint = path.to_owned();
    let server = std::thread::spawn(move || {
      let mut stream = accept(listener).unwrap();
      Operation::new(None, Cancellation::None)
        .read_to_end(&mut stream, REQUEST_LIMIT)
        .unwrap();
      std::fs::remove_file(endpoint).unwrap();
      // EOF without a reply, exactly as Owner Drop can cancel an accepted RPC.
    });
    let failure = inspect(path, id, None).unwrap_err();
    server.join().unwrap();
    assert_eq!(failure.kind, FailureKind::ClosedSession(id.to_owned()));
    failure
  }

  #[test]
  fn own_endpoint_eof_before_natural_exit_preserves_outcome_and_final_logs() {
    for status in [0u8, 1, 4] {
      let (directory, initial, listener) = endpoint();
      let id = new_id().unwrap();
      let path = initial.with_file_name(format!("{id}.sock"));
      std::fs::rename(initial, &path).unwrap();
      let mut log = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(directory.0.join(format!("{id}.log")))
        .unwrap();
      let mut startup = Startup::Spawned {
        id: id.clone(),
        process: gated_helper(Some(&log)),
      };
      let failure = closing_endpoint(&path, &id, listener);
      let Startup::Spawned { process, .. } = &mut startup else {
        unreachable!()
      };
      assert!(
        process.try_wait().unwrap().is_none(),
        "EOF precedes helper OS completion"
      );
      release_helper(&mut startup, status);
      let failure = startup.resolve_disconnection(
        failure,
        None,
        &directory.0,
        Instant::now() + Duration::from_secs(2),
      );
      let expected = if status == 4 {
        "startup_timeout"
      } else {
        "startup_failed"
      };
      assert_eq!(failure.kind.wire().1, expected, "{failure:?}");
      std::fs::remove_file(directory.0.join(format!("{id}.log"))).unwrap();
      assert!(log_tail(&mut log).contains("child-startup-diagnostic"));
      assert_eq!(
        failure.report(true, Some(&mut log)),
        if status == 4 { 4 } else { 1 }
      );
    }
  }

  #[test]
  fn natural_helper_exit_does_not_hide_malformed_or_unsafe_ipc() {
    for malformed in [true, false] {
      let (directory, initial, listener) = endpoint();
      let id = new_id().unwrap();
      let path = initial.with_file_name(format!("{id}.sock"));
      std::fs::rename(initial, &path).unwrap();
      let mut startup = Startup::Spawned {
        id: id.clone(),
        process: gated_helper(None),
      };
      let failure = if malformed {
        let endpoint = path.clone();
        let server = std::thread::spawn(move || {
          let mut stream = accept(listener).unwrap();
          let operation = Operation::new(None, Cancellation::None);
          operation.read_to_end(&mut stream, REQUEST_LIMIT).unwrap();
          operation.write_all(&mut stream, b"{").unwrap();
          std::fs::remove_file(endpoint).unwrap();
        });
        let failure = inspect(&path, &id, None).unwrap_err();
        server.join().unwrap();
        failure
      } else {
        drop(listener);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, b"untrusted state").unwrap();
        let failure = inspect(&path, &id, None).unwrap_err();
        std::fs::remove_file(&path).unwrap();
        failure
      };
      release_helper(&mut startup, 1);
      let Startup::Spawned { process, .. } = &mut startup else {
        unreachable!()
      };
      let outcome = complete_helper(process);
      let failure = startup.resolve_disconnection(
        failure,
        Some(outcome),
        &directory.0,
        Instant::now() + Duration::from_secs(1),
      );
      assert_eq!(failure.kind, FailureKind::Control, "{failure:?}");
    }
  }

  #[test]
  fn a_foreign_disconnect_cannot_be_attributed_to_the_owned_helper() {
    let (directory, _, _) = endpoint();
    let mut startup = Startup::Spawned {
      id: new_id().unwrap(),
      process: gated_helper(None),
    };
    release_helper(&mut startup, 1);
    let Startup::Spawned { process, .. } = &mut startup else {
      unreachable!()
    };
    let outcome = complete_helper(process);
    let foreign = new_id().unwrap();
    let failure = startup.resolve_disconnection(
      Failure::new(FailureKind::ClosedSession(foreign.clone()), "peer closed"),
      Some(outcome),
      &directory.0,
      Instant::now() + Duration::from_secs(1),
    );
    assert_eq!(failure.kind, FailureKind::ClosedSession(foreign));
  }

  #[test]
  fn natural_exit_observation_is_bounded_and_never_reaps_on_timeout() {
    let mut child = gated_helper(None);
    let deadline = Instant::now() + Duration::from_millis(100);
    assert!(child.wait_until(deadline).unwrap().is_none());
    assert!(Instant::now() >= deadline);
    writeln!(child.child.stdin.take().unwrap(), "1").unwrap();
    let status = child
      .wait_until(Instant::now() + Duration::from_secs(2))
      .unwrap()
      .unwrap();
    assert_eq!(status.code(), Some(1));
  }

  fn precreated_log(directory: &Path, id: &str) -> File {
    OpenOptions::new()
      .read(true)
      .write(true)
      .create_new(true)
      .mode(0o600)
      .custom_flags(libc::O_NOFOLLOW)
      .open(directory.join(format!("{id}.log")))
      .unwrap()
  }

  #[test]
  fn capture_lease_preserves_an_active_marker_and_the_final_tail() {
    let (directory, _, _) = endpoint();
    let id = new_id().unwrap();
    let path = directory.0.join(format!("{id}.log"));
    let mut retained = precreated_log(&directory.0, &id);
    let mut helper = gated_helper(None);
    writeln!(helper.child.stdin.take().unwrap(), "1").unwrap();
    complete_helper(&mut helper);
    let lease = OpenOptions::new()
      .read(true)
      .write(true)
      .open(&path)
      .unwrap();
    assert_eq!(
      unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
      0,
    );
    let mut collector = lease.try_clone().unwrap();
    drop(lease);
    assert!(!reclaim_finished_capture(&retained, &path).unwrap());
    assert!(path.exists(), "an empty active marker is not an orphan");
    collector.write_all(b"final child diagnostic").unwrap();
    remove_original_log(&collector, &path).unwrap();
    assert!(!reclaim_finished_capture(&retained, &path).unwrap());
    drop(collector);
    wait_for_cleanup(
      &directory.0.join(format!("{id}.sock")),
      &id,
      Instant::now() + Duration::from_secs(2),
      CleanupProof::Spawned {
        process: &mut helper,
        log: &retained,
      },
    )
    .unwrap();
    assert_eq!(log_tail(&mut retained), "final child diagnostic");
  }

  #[test]
  fn capture_reclamation_preserves_foreign_replacements_and_the_original_failure() {
    enum Replacement {
      Regular,
      Symlink,
      Socket,
    }
    for replacement in [
      Replacement::Regular,
      Replacement::Symlink,
      Replacement::Socket,
    ] {
      let (directory, _, _) = endpoint();
      let id = new_id().unwrap();
      let foreign_id = new_id().unwrap();
      let path = directory.0.join(format!("{id}.log"));
      let target = directory.0.join("foreign.data");
      let mut log = precreated_log(&directory.0, &id);
      log.write_all(b"original diagnostic").unwrap();
      let mut startup = Startup::Spawned {
        id: id.clone(),
        process: gated_helper(None),
      };
      let failure = foreign_terminal_failure(&mut startup, &directory.0, &foreign_id);
      std::fs::remove_file(&path).unwrap();
      std::fs::write(&target, b"foreign").unwrap();
      let listener = match replacement {
        Replacement::Regular => {
          std::fs::write(&path, b"foreign").unwrap();
          std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
          None
        }
        Replacement::Symlink => {
          std::os::unix::fs::symlink(&target, &path).unwrap();
          None
        }
        Replacement::Socket => {
          let listener = UnixListener::bind(&path).unwrap();
          std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))
            .unwrap();
          Some(listener)
        }
      };
      let Startup::Spawned { process, .. } = &mut startup else {
        unreachable!()
      };
      cleanup_spawned(&id, process, &failure, &directory.0, &log).unwrap();
      assert_eq!(failure.kind.wire(), (1, "startup_failed"));
      assert_eq!(
        failure.kind,
        FailureKind::Terminated {
          session_id: foreign_id,
          outcome: crate::runner::RunOutcome::Exited(7),
        },
      );
      assert_eq!(log_tail(&mut log), "original diagnostic");
      if let Some(listener) = listener {
        drop(UnixStream::connect(&path).unwrap());
        assert!(accept(listener).is_some());
      } else {
        assert_eq!(std::fs::read(&path).unwrap(), b"foreign");
      }
    }
  }

  fn foreign_terminal_failure(
    startup: &mut Startup,
    directory: &Path,
    foreign_id: &str,
  ) -> Failure {
    let mut snapshot = session_record(foreign_id, &directory.join("fixture.sock"));
    snapshot.termination = Some(crate::runner::RunOutcome::Exited(7));
    let identity = crate::session::Identity {
      bytes: snapshot.identity.clone(),
      cwd: snapshot.cwd.clone(),
    };
    startup
      .observed(
        Ok(Some(snapshot)),
        &identity,
        directory,
        Instant::now() + Duration::from_secs(2),
      )
      .unwrap_err()
  }

  #[test]
  fn foreign_terminal_snapshot_stops_the_owned_live_helper_and_preserves_its_error() {
    let (directory, initial, listener) = endpoint();
    let id = new_id().unwrap();
    let foreign_id = new_id().unwrap();
    let path = initial.with_file_name(format!("{id}.sock"));
    std::fs::rename(initial, &path).unwrap();
    let log = precreated_log(&directory.0, &id);
    let mut startup = Startup::Spawned {
      id: id.clone(),
      process: gated_helper(None),
    };
    let failure = foreign_terminal_failure(&mut startup, &directory.0, &foreign_id);
    let Startup::Spawned { process, .. } = &mut startup else {
      unreachable!()
    };
    assert!(process.try_wait().unwrap().is_none());
    let pid = process.child.id();
    let (stopped, stopping) = mpsc::channel();
    let endpoint = path.clone();
    let expected_request = format!("stop {id}");
    let server = std::thread::spawn(move || {
      let mut stream = accept(listener).unwrap();
      let operation = Operation::new(None, Cancellation::None);
      let request = operation.read_to_end(&mut stream, REQUEST_LIMIT).unwrap();
      assert_eq!(request, expected_request.as_bytes());
      std::fs::remove_file(endpoint).unwrap();
      operation.write_all(&mut stream, b"stopping").unwrap();
      // Only this retained fixture child can be signaled; it is not reaped
      // until this exact private endpoint has accepted its stop request.
      assert_eq!(unsafe { libc::kill(pid as libc::pid_t, libc::SIGTERM) }, 0);
      stopped.send(()).unwrap();
    });
    cleanup_spawned(&id, process, &failure, &directory.0, &log).unwrap();
    stopping.recv_timeout(Duration::from_secs(2)).unwrap();
    server.join().unwrap();
    let status = process
      .wait_until(Instant::now() + Duration::from_secs(2))
      .unwrap()
      .unwrap();
    assert_eq!(
      std::os::unix::process::ExitStatusExt::signal(&status),
      Some(libc::SIGTERM),
    );
    assert_eq!(
      failure.kind,
      FailureKind::Terminated {
        session_id: foreign_id,
        outcome: crate::runner::RunOutcome::Exited(7),
      },
    );
    assert_eq!(failure.kind.wire(), (1, "startup_failed"));
  }

  #[test]
  fn foreign_terminal_before_own_endpoint_cancels_only_the_retained_helper() {
    let (directory, initial, foreign_listener) = endpoint();
    let id = new_id().unwrap();
    let foreign_id = new_id().unwrap();
    let foreign_path = initial.with_file_name(format!("{foreign_id}.sock"));
    std::fs::rename(initial, &foreign_path).unwrap();
    let log = precreated_log(&directory.0, &id);
    let mut startup = Startup::Spawned {
      id: id.clone(),
      process: gated_helper(None),
    };
    let failure = foreign_terminal_failure(&mut startup, &directory.0, &foreign_id);
    let Startup::Spawned { process, .. } = &mut startup else {
      unreachable!()
    };
    assert!(process.try_wait().unwrap().is_none());
    cleanup_spawned(&id, process, &failure, &directory.0, &log).unwrap();
    assert!(!directory.0.join(format!("{id}.log")).exists());
    let status = process.try_wait().unwrap().unwrap();
    assert_eq!(
      std::os::unix::process::ExitStatusExt::signal(&status),
      Some(libc::SIGKILL),
    );
    assert_eq!(
      failure.kind,
      FailureKind::Terminated {
        session_id: foreign_id,
        outcome: crate::runner::RunOutcome::Exited(7),
      },
    );
    assert_eq!(failure.kind.wire(), (1, "startup_failed"));
    drop(UnixStream::connect(&foreign_path).unwrap());
    assert!(accept(foreign_listener).is_some());
  }

  #[test]
  fn missing_endpoint_cancellation_settles_the_existing_passive_observer() {
    let (directory, initial, listener) = endpoint();
    let id = new_id().unwrap();
    let path = initial.with_file_name(format!("{id}.sock"));
    std::fs::rename(initial, &path).unwrap();
    let log = precreated_log(&directory.0, &id);
    let mut startup = Startup::Spawned {
      id: id.clone(),
      process: gated_helper(None),
    };
    let failure = closing_endpoint(&path, &id, listener);
    let failure = startup.resolve_disconnection(
      failure,
      None,
      &directory.0,
      Instant::now() + Duration::from_millis(100),
    );
    let Startup::Spawned { process, .. } = &mut startup else {
      unreachable!()
    };
    assert!(process.observer.is_some(), "natural exit is still pending");
    cleanup_spawned(&id, process, &failure, &directory.0, &log).unwrap();
    let status = process.try_wait().unwrap().unwrap();
    assert_eq!(
      std::os::unix::process::ExitStatusExt::signal(&status),
      Some(libc::SIGKILL),
    );
    assert_eq!(failure.kind, FailureKind::ClosedSession(id));
    assert_eq!(failure.kind.wire(), (1, "control_unavailable"));
  }

  #[test]
  fn readiness_does_not_skip_a_non_http_first_tcp_success() {
    let mut addresses: Vec<_> = "localhost:0"
      .to_socket_addrs()
      .expect("localhost resolution")
      .collect();
    addresses.dedup();
    let first = TcpListener::bind(addresses[0]).expect("first localhost listener");
    let port = first.local_addr().expect("first address").port();
    let mut listeners = vec![first];
    for address in &mut addresses[1..] {
      address.set_port(port);
      listeners.push(TcpListener::bind(*address).expect("other localhost listener"));
    }
    let servers: Vec<_> = listeners
      .into_iter()
      .enumerate()
      .map(|(index, listener)| {
        std::thread::spawn(move || {
          let operation = Operation::new(None, Cancellation::None);
          if !operation
            .wait(
              listener.as_raw_fd(),
              libc::POLLIN,
              Instant::now() + Duration::from_millis(500),
            )
            .expect("bounded probe acceptance")
          {
            return;
          }
          let (mut stream, _) = listener.accept().expect("probe connection");
          stream
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("bounded request");
          {
            let mut reader = std::io::BufReader::new(&mut stream);
            let mut line = Vec::new();
            loop {
              line.clear();
              let read =
                std::io::BufRead::read_until(&mut reader, b'\n', &mut line).expect("probe request");
              assert_ne!(read, 0, "probe closed before its headers ended");
              if line == b"\r\n" {
                break;
              }
            }
          }
          let reply: &[u8] = if index == 0 {
            b"not an HTTP response\r\n"
          } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
          };
          stream.write_all(reply).expect("probe response");
        })
      })
      .collect();
    let ready = target_ready(&TargetUrl {
      host: "localhost".into(),
      port,
    });
    for server in servers {
      server.join().expect("probe server");
    }
    assert!(
      !ready,
      "a later HTTP listener cannot override the selected TCP backend"
    );
  }

  #[test]
  fn completed_helper_rejects_its_own_stale_ready_snapshot_but_accepts_a_live_winner() {
    for status in [0u8, 1, 4] {
      let id = new_id().unwrap();
      let mut snapshot = session_record(&id, Path::new("/tmp/control.sock"));
      snapshot.primary_route = Some(Route {
        local_port: 5173,
        url: "https://fixture.ts.net:5173/".into(),
      });
      let identity = crate::session::Identity {
        bytes: snapshot.identity.clone(),
        cwd: snapshot.cwd.clone(),
      };
      let mut startup = Startup::Spawned {
        id,
        process: gated_helper(None),
      };
      release_helper(&mut startup, status);
      let Startup::Spawned { process, .. } = &mut startup else {
        unreachable!()
      };
      let outcome = complete_helper(process);
      let deadline = Instant::now() + Duration::from_secs(1);
      let failure = startup
        .observed(
          Ok(Some(snapshot.clone())),
          &identity,
          Path::new("/tmp"),
          deadline,
        )
        .unwrap_err();
      assert_eq!(
        failure.kind,
        FailureKind::Terminated {
          session_id: snapshot.session_id.clone(),
          outcome,
        },
      );
      snapshot.session_id = new_id().unwrap();
      let winner = startup
        .observed(Ok(Some(snapshot)), &identity, Path::new("/tmp"), deadline)
        .unwrap()
        .unwrap();
      assert!(winner.reused);
      assert!(matches!(winner.session.readiness(), Readiness::Ready));
    }
  }

  #[test]
  fn inspect_accepts_a_valid_response_delayed_beyond_the_old_socket_timeout() {
    let (_directory, path, listener) = endpoint();
    let id = new_id().unwrap();
    let record = session_record(&id, &path);
    let server = std::thread::spawn(move || {
      let Some(mut stream) = accept(listener) else {
        return;
      };
      let operation = Operation::new(None, Cancellation::None);
      let request = operation.read_to_end(&mut stream, REQUEST_LIMIT).unwrap();
      assert_eq!(request, format!("inspect {}", record.session_id).as_bytes());
      operation.pause(Duration::from_millis(1200)).unwrap();
      let mut response = Vec::new();
      serde_json::to_writer(
        &mut response,
        &(
          &record.identity,
          &record.target,
          &record.termination,
          &record,
        ),
      )
      .unwrap();
      operation.write_all(&mut stream, &response).unwrap();
    });
    let session = inspect(&path, &id, None).unwrap().unwrap();
    assert_eq!(session.session_id, id);
    assert_eq!(session.command, ["vp", "dev", "--label", "two words"]);
    server.join().unwrap();
  }

  #[test]
  fn control_response_drips_do_not_restart_the_absolute_deadline() {
    let (_directory, path, listener) = endpoint();
    let (stop, stopped) = mpsc::channel();
    let server = std::thread::spawn(move || {
      let Some(mut stream) = accept(listener) else {
        return;
      };
      let operation = Operation::new(
        Some(Instant::now() + Duration::from_secs(3)),
        Cancellation::None,
      );
      operation.read_to_end(&mut stream, REQUEST_LIMIT).unwrap();
      while matches!(
        stopped.recv_timeout(Duration::from_millis(20)),
        Err(mpsc::RecvTimeoutError::Timeout)
      ) {
        if operation.write_all(&mut stream, b" ").is_err() {
          break;
        }
      }
    });
    let started = Instant::now();
    let failure =
      request(&path, "inspect", Some(started + Duration::from_millis(100))).unwrap_err();
    assert_eq!(failure.kind, FailureKind::ControlTimedOut);
    assert_eq!(failure.kind.wire(), (1, "control_unavailable"));
    assert!(started.elapsed() < Duration::from_secs(1));
    let _ = stop.send(());
    server.join().unwrap();
  }

  #[test]
  fn cleanup_inspection_deadline_retains_the_stop_timeout_class() {
    let (_directory, path, listener) = endpoint();
    let id = new_id().unwrap();
    let (release, released) = mpsc::channel();
    let server = std::thread::spawn(move || {
      let mut stream = accept(listener).unwrap();
      Operation::new(None, Cancellation::None)
        .read_to_end(&mut stream, REQUEST_LIMIT)
        .unwrap();
      let _ = released.recv_timeout(Duration::from_secs(2));
    });
    let failure =
      endpoint_pending(&path, &id, Instant::now() + Duration::from_millis(100)).unwrap_err();
    assert_eq!(failure.kind.wire(), (4, "stop_timeout"), "{failure:?}");
    release.send(()).unwrap();
    server.join().unwrap();
  }

  #[test]
  fn control_rejects_an_oversized_response_instead_of_accepting_a_truncated_frame() {
    let (_directory, path, listener) = endpoint();
    let server = std::thread::spawn(move || {
      let Some(mut stream) = accept(listener) else {
        return;
      };
      let operation = Operation::new(None, Cancellation::None);
      operation.read_to_end(&mut stream, REQUEST_LIMIT).unwrap();
      let _ = operation.write_all(&mut stream, &vec![b' '; 1024 * 1024 + 1]);
    });
    let failure = request(&path, "inspect", None).unwrap_err();
    assert_eq!(failure.kind, FailureKind::Control);
    server.join().unwrap();
  }
}
