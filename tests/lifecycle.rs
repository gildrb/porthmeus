//! Real process supervision against a fake Tailscale CLI, never a live tailnet.
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);
static POSIX_SHELL: OnceLock<PathBuf> = OnceLock::new();

fn runfiles_bin(variable: &str, cargo_path: Option<&str>) -> PathBuf {
  if let Some(value) = std::env::var_os(variable) {
    let path = PathBuf::from(value);
    if path.is_absolute() {
      return path;
    }
    let root = std::env::var_os("RUNFILES_DIR").or_else(|| std::env::var_os("TEST_SRCDIR"));
    if let Some(root) = root {
      let candidate = PathBuf::from(root).join(&path);
      if candidate.is_file() {
        return candidate;
      }
    }
    return path;
  }
  cargo_path
    .map(PathBuf::from)
    .expect("test binary path variable or Cargo test binary path")
}

fn porthmeus_bin() -> PathBuf {
  runfiles_bin("PORTHMEUS_BIN", option_env!("CARGO_BIN_EXE_porthmeus"))
}

fn publisher_bin() -> PathBuf {
  runfiles_bin(
    "PORTHMEUS_PUBLISHER_BIN",
    option_env!("CARGO_BIN_EXE_porthmeus-publisher"),
  )
}

const LIMIT: Duration = Duration::from_secs(8);
const FAKE: &str = concat!(
  r#"set -eu
if [ "$1" = status ]; then
  printf '%s\n' '{"BackendState":"Running","Self":{"#,
  r#""DNSName":"fixture.ts.net.","CapMap":{"https":null}}}'
  exit
fi
if [ "$1" = serve ] && [ "${2:-}" = status ]; then
  if [ -f "$FAKE_STATE/route.ready" ]; then
    route=
    IFS= read -r route < "$FAKE_STATE/route.json" || :
    if [ -f "$FAKE_STATE/route.ready" ]; then
      printf '%s\n' "$route"
      exit
    fi
  fi
  printf 'null\n'
  exit
fi
if [ "$1" = serve ]; then
  port=${3#--https=}
  waiter=
  stop() {
    trap '' INT TERM HUP
    if [ -n "$waiter" ]; then
      kill -TERM "$waiter" 2>/dev/null || :
      wait "$waiter" 2>/dev/null || :
    fi
    if [ -n "${FAKE_CLEANUP_DELAY:-}" ]; then sleep "$FAKE_CLEANUP_DELAY"; fi
    rm -f "$FAKE_STATE/route.ready" "$FAKE_STATE/route.json"
    printf stopped > "$FAKE_STATE/cleaned"
    exit 0
  }
  trap stop INT TERM HUP
  printf '%s\n' "$$" > "$FAKE_STATE/serve.pid"
  if [ "${FAKE_SERVE_NOISE:-0}" = 1 ]; then
    printf dropped-diagnostic-prefix >&2
    head -c 200000 /dev/zero | tr '\000' x >&2
    printf '\nfinal-serve-diagnostic\n' >&2
  fi
  if [ "${FAKE_SERVE_CONFLICT_ONCE:-0}" = 1 ]; then
    printf 'attempt\n' >> "$FAKE_STATE/serve-attempts"
    if [ "$(wc -l < "$FAKE_STATE/serve-attempts" | tr -d ' ')" = 1 ]; then
      printf 'etag mismatch\n' >&2
      exit 1
    fi
  fi
  if [ "${FAKE_SERVE_FAIL:-0}" = 1 ]; then
    printf 'terminal-serve-error\n' >&2
    printf stopped > "$FAKE_STATE/cleaned"
    exit 1
  fi
  printf '{"Foreground":{"fixture":{"Web":{"fixture.ts.net:%s":{"Handlers":{"/":{"#,
  r#""Proxy":"%s"}}}}}}}' "$port" "$4" > "$FAKE_STATE/route.json"
  if [ "${FAKE_HOLD_SERVE:-0}" != 1 ]; then
    if [ -n "${FAKE_START_DELAY:-}" ]; then sleep "$FAKE_START_DELAY"; fi
    : > "$FAKE_STATE/route.ready"
  fi
  while :; do
    sleep 3600 &
    waiter=$!
    wait "$waiter"
  done
fi
exit 1
"#
);

fn fixture_shell() -> &'static Path {
  POSIX_SHELL.get_or_init(|| {
    let path = std::env::var_os("PATH").expect("PATH for the POSIX shell fixture");
    let shell = std::env::split_paths(&path)
      .map(|directory| directory.join("sh"))
      .find(|candidate| {
        fs::metadata(candidate)
          .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
      })
      .expect("executable POSIX sh on PATH");
    let parent = shell.parent().expect("shell parent directory");
    let parent = if parent.as_os_str().is_empty() {
      Path::new(".")
    } else {
      parent
    };
    // Keep argv[0]'s basename `sh`: using its final `bash` target changes shell mode.
    fs::canonicalize(parent)
      .expect("canonical shell parent")
      .join("sh")
  })
}

struct Process {
  child: Child,
  lines: Receiver<String>,
}

impl Process {
  fn start(mut command: Command) -> Self {
    let program = command.get_program().to_owned();
    let mut child = command
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::piped())
      .spawn()
      .unwrap_or_else(|error| panic!("start fixture process {program:?}: {error}"));
    let (sender, lines) = mpsc::channel();
    for stream in [
      Box::new(child.stdout.take().expect("stdout")) as Box<dyn Read + Send>,
      Box::new(child.stderr.take().expect("stderr")),
    ] {
      let sender = sender.clone();
      std::thread::spawn(move || {
        for line in BufReader::new(stream).lines() {
          let Ok(line) = line else { break };
          if sender.send(line).is_err() {
            break;
          }
        }
      });
    }
    Self { child, lines }
  }

  fn ready(&mut self) -> String {
    let deadline = Instant::now() + LIMIT;
    let mut output = Vec::new();
    loop {
      let line = self
        .lines
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap_or_else(|error| panic!("URL not published: {error}; {output:?}"));
      if let Some(url) = line.strip_prefix("Porthmeus URL: ") {
        return url.to_string();
      }
      output.push(line);
    }
  }

  fn wait(&mut self) -> ExitStatus {
    let deadline = Instant::now() + LIMIT;
    loop {
      if let Some(status) = self.child.try_wait().expect("wait for process") {
        return status;
      }
      assert!(
        Instant::now() < deadline,
        "process did not stop in bounded time"
      );
      std::thread::sleep(Duration::from_millis(10));
    }
  }

  fn json(&mut self, expected_code: i32) -> serde_json::Value {
    assert_eq!(self.wait().code(), Some(expected_code));
    serde_json::from_str(&self.finished_output()).expect("one complete JSON result")
  }

  fn finished_output(&self) -> String {
    let deadline = Instant::now() + LIMIT;
    let mut output = Vec::new();
    loop {
      match self
        .lines
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
      {
        Ok(line) => output.push(line),
        Err(mpsc::RecvTimeoutError::Disconnected) => return output.join("\n"),
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("fixture output did not close"),
      }
    }
  }

  fn output(&self) -> String {
    self.lines.try_iter().collect::<Vec<_>>().join("\n")
  }
}

impl Drop for Process {
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

struct Fixture {
  directory: PathBuf,
  backend: Process,
  port: u16,
}

impl Fixture {
  fn new() -> Self {
    let directory = PathBuf::from("/tmp").join(format!(
      "p-lc-{}-{}",
      std::process::id(),
      NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir(&directory).expect("isolated fixture directory");
    let shell = fixture_shell();
    let mut script = fs::File::create(directory.join("tailscale")).expect("fake CLI");
    script.write_all(b"#!").expect("interpreter marker");
    script
      .write_all(shell.as_os_str().as_bytes())
      .expect("POSIX interpreter");
    script.write_all(b"\n").expect("interpreter line");
    script.write_all(FAKE.as_bytes()).expect("fake CLI body");
    drop(script);
    fs::set_permissions(
      directory.join("tailscale"),
      fs::Permissions::from_mode(0o700),
    )
    .expect("executable fake CLI");
    let mut command = Command::new(std::env::current_exe().expect("test executable"));
    command
      .args(["--exact", "server_fixture", "--nocapture"])
      .env("PORTHMEUS_SERVER_FIXTURE", directory.join("backend.port"));
    let backend = Process::start(command);
    wait_until(|| directory.join("backend.port").exists());
    let port = fs::read_to_string(directory.join("backend.port"))
      .expect("backend port")
      .parse()
      .expect("port number");
    Self {
      directory,
      backend,
      port,
    }
  }

  fn untargeted(&self, idle: &str) -> Command {
    let mut command = Command::new(porthmeus_bin());
    command
      .current_dir(&self.directory)
      .env("XDG_RUNTIME_DIR", &self.directory)
      .env("FAKE_STATE", &self.directory)
      .env_remove("PORTHMEUS_IGNORE")
      .env_remove("PORTHMEUS_PUBLISHER")
      .args([
        "--tailscale-cli",
        self.directory.join("tailscale").to_str().expect("CLI path"),
        "--idle-timeout",
        idle,
        "--timeout",
        "5s",
      ]);
    command
  }

  fn command(&self, idle: &str, owned: bool) -> Command {
    let mut command = Command::new(porthmeus_bin());
    command
      .current_dir(&self.directory)
      .env("XDG_RUNTIME_DIR", &self.directory)
      .env("FAKE_STATE", &self.directory)
      .env_remove("PORTHMEUS_IGNORE")
      .args([
        "--tailscale-cli",
        self.directory.join("tailscale").to_str().expect("CLI path"),
        "--target",
        &format!("http://127.0.0.1:{}", self.port),
        "--idle-timeout",
        idle,
      ]);
    if owned {
      command.args([
        "sh",
        "-c",
        "echo launch >> launches; echo $$ > leader.pid; sleep 60 & echo $! > descendant.pid; wait",
      ]);
    }
    command
  }

  fn child_gate(&self, command: &mut Command) -> std::os::unix::net::UnixListener {
    let path = self.directory.join("child-gate.sock");
    let listener = std::os::unix::net::UnixListener::bind(&path).expect("child exit gate");
    listener
      .set_nonblocking(true)
      .expect("bounded gate acceptance");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private gate");
    command
      .arg(std::env::current_exe().expect("child fixture executable"))
      .args(["--exact", "gated_child_fixture", "--nocapture"])
      .env("PORTHMEUS_CHILD_GATE", path);
    listener
  }

  fn bridge(&self) -> String {
    assert!(
      self.directory.join("route.ready").exists(),
      "route is committed"
    );
    let document: serde_json::Value = serde_json::from_slice(
      &fs::read(self.directory.join("route.json")).expect("published route"),
    )
    .expect("route JSON");
    let web = document["Foreground"]["fixture"]["Web"]
      .as_object()
      .expect("Web routes");
    web.values().next().expect("one route")["Handlers"]["/"]["Proxy"]
      .as_str()
      .expect("bridge URL")
      .trim_start_matches("http://")
      .to_string()
  }

  fn request(&self, host: &str, origin: Option<&str>) -> String {
    let mut stream = TcpStream::connect(self.bridge()).expect("bridge connection");
    stream
      .set_read_timeout(Some(Duration::from_secs(1)))
      .expect("bounded response");
    write!(stream, "GET / HTTP/1.1\r\nHost: {host}\r\n").expect("request");
    if let Some(origin) = origin {
      write!(stream, "Origin: {origin}\r\n").expect("origin");
    }
    stream.write_all(b"\r\n").expect("end request");
    let mut response = String::new();
    stream.read_to_string(&mut response).expect("response");
    response
  }

  fn prune_registry(&self) {
    let output = Command::new(porthmeus_bin())
      .arg("url")
      .env("XDG_RUNTIME_DIR", &self.directory)
      .output()
      .expect("prune hard-killed session through URL lookup");
    assert_eq!(output.status.code(), Some(1), "no live session URL remains");
    assert!(
      output.stdout.is_empty(),
      "a dead session must not publish a URL"
    );
  }

  fn assert_clean(&self, owned: bool) {
    // A hard-killed supervisor exits before its guardians finish cleanup.
    // Relaunch only after every inherited lifetime lock is released.
    let locks = self
      .directory
      .join(format!("porthmeus-sessions-{}", unsafe { libc::geteuid() }));
    wait_until(|| {
      fs::read_dir(&locks).expect("session locks").all(|entry| {
        let file = fs::File::open(entry.expect("lock entry").path()).expect("open lock");
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) == 0 }
      })
    });
    let serve = self.directory.join("serve.pid");
    if serve.exists() {
      wait_until(|| self.directory.join("cleaned").exists());
      wait_until(|| !running(read_pid(&serve)));
    }
    assert!(
      !self.directory.join("route.ready").exists(),
      "owned route publication is removed"
    );
    assert!(
      !self.directory.join("route.json").exists(),
      "owned config data is removed"
    );
    let record = self.directory.join("porthmeus");
    if record.exists() {
      assert!(
        !fs::read_dir(record)
          .expect("registry directory")
          .any(|entry| entry
            .expect("registry entry")
            .file_name()
            .to_string_lossy()
            .starts_with("routes-")),
        "registry record removed"
      );
    }
    if owned {
      for name in ["leader.pid", "descendant.pid"] {
        let pid = read_pid(&self.directory.join(name));
        wait_until(|| !running(pid));
      }
    }
  }
}

impl Drop for Fixture {
  fn drop(&mut self) {
    let _ = self.backend.child.kill();
    let _ = self.backend.child.wait();
    let _ = fs::remove_dir_all(&self.directory);
  }
}

struct ExternalServer {
  child: Child,
  script: PathBuf,
  port: u16,
}

impl ExternalServer {
  fn start(fixture: &Fixture) -> Self {
    let script = fixture.directory.join("vp");
    fs::write(
      &script,
      "#!/bin/sh\nset -eu\nprintf 'launch\\n' >> launches\n\
       \"$PORTHMEUS_TEST_BIN\" --exact server_fixture --nocapture &\n\
       child=$!\ntrap 'kill \"$child\" 2>/dev/null || :' TERM INT HUP\n\
       wait \"$child\"\n",
    )
    .expect("external server script");
    fs::set_permissions(&script, fs::Permissions::from_mode(0o700))
      .expect("executable external script");
    let port_file = fixture.directory.join("external.port");
    let mut command = Command::new(&script);
    command
      .arg("dev")
      .current_dir(&fixture.directory)
      .env(
        "PORTHMEUS_TEST_BIN",
        std::env::current_exe().expect("test executable"),
      )
      .env("PORTHMEUS_SERVER_FIXTURE", &port_file)
      .stdin(Stdio::null())
      .stdout(Stdio::null())
      .stderr(Stdio::null());
    {
      use std::os::unix::process::CommandExt;
      command.process_group(0);
    }
    let child = command.spawn().expect("start external server");
    wait_until(|| port_file.exists());
    let port = fs::read_to_string(&port_file)
      .expect("external port")
      .parse()
      .expect("port number");
    Self {
      child,
      script,
      port,
    }
  }

  fn pid(&self) -> u32 {
    self.child.id()
  }
}

impl Drop for ExternalServer {
  fn drop(&mut self) {
    let group = self.child.id() as libc::pid_t;
    unsafe {
      libc::kill(-group, libc::SIGTERM);
    }
    let deadline = Instant::now() + LIMIT;
    let mut exited = false;
    while !exited && Instant::now() < deadline {
      exited = matches!(self.child.try_wait(), Ok(Some(_)));
      if !exited {
        std::thread::sleep(Duration::from_millis(10));
      }
    }
    if !exited {
      unsafe {
        libc::kill(-group, libc::SIGKILL);
      }
      let _ = self.child.wait();
    }
  }
}

fn read_pid(path: &Path) -> u32 {
  fs::read_to_string(path)
    .expect("pid file")
    .trim()
    .parse()
    .expect("pid number")
}

#[cfg(target_os = "linux")]
fn running(pid: u32) -> bool {
  if !porthmeus::signal::signal_pid(pid, 0) {
    return false;
  }
  if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
    return stat
      .rsplit_once(')')
      .is_some_and(|(_, fields)| !fields.trim_start().starts_with('Z'));
  }
  true
}

#[cfg(not(target_os = "linux"))]
fn running(pid: u32) -> bool {
  porthmeus::signal::signal_pid(pid, 0)
}

fn wait_until(mut condition: impl FnMut() -> bool) {
  let deadline = Instant::now() + LIMIT;
  while !condition() {
    assert!(
      Instant::now() < deadline,
      "fixture did not reach expected state"
    );
    std::thread::sleep(Duration::from_millis(10));
  }
}

#[test]
fn server_fixture() {
  let Some(path) = std::env::var_os("PORTHMEUS_SERVER_FIXTURE") else {
    return;
  };
  if let Ok(message) = std::env::var("PORTHMEUS_SERVER_LOG") {
    eprintln!("{message}");
  }
  let listener = TcpListener::bind("127.0.0.1:0").expect("backend listener");
  let path = PathBuf::from(path);
  let temporary = path.with_extension("tmp");
  fs::write(
    &temporary,
    listener
      .local_addr()
      .expect("backend address")
      .port()
      .to_string(),
  )
  .expect("publish backend port");
  fs::rename(temporary, path).expect("atomic backend publication");
  let status = std::env::var("PORTHMEUS_SERVER_STATUS").unwrap_or_else(|_| "200 OK".into());
  for incoming in listener.incoming() {
    let mut stream = incoming.expect("backend connection");
    let status = status.clone();
    std::thread::spawn(move || {
      let mut request = Vec::new();
      let mut byte = [0u8];
      while stream.read_exact(&mut byte).is_ok() {
        request.push(byte[0]);
        if request.ends_with(b"\r\n\r\n") {
          break;
        }
      }
      if String::from_utf8_lossy(&request)
        .to_ascii_lowercase()
        .contains("upgrade: websocket")
      {
        if stream
          .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\n\r\n",
          )
          .is_err()
        {
          return;
        }
        while stream.write_all(&[0x89, 0]).is_ok() {
          std::thread::sleep(Duration::from_millis(20));
        }
      } else {
        let _ = write!(stream, "HTTP/1.0 {status}\r\nContent-Length: 2\r\n\r\nok");
      }
    });
  }
}

#[test]
fn foreground_adopts_existing_same_project_server_without_owning_it() {
  let fixture = Fixture::new();
  let external = ExternalServer::start(&fixture);
  let mut command = fixture.untargeted("0.4s");
  command.arg(&external.script).arg("dev");
  let mut process = Process::start(command);
  let url = process.ready();
  let authority = url.trim_start_matches("https://").trim_end_matches('/');
  let response = fixture.request(authority, None);
  assert!(response.contains("200 OK"), "{response}");
  assert!(process.wait().success());
  wait_until(|| process.output().contains("idle timeout reached"));
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("launch marker"),
    "launch\n"
  );
  assert!(
    running(external.pid()),
    "adopted server survives idle cleanup"
  );
  fixture.assert_clean(false);
  assert!(
    running(external.pid()),
    "adopted server survives route cleanup"
  );
}

#[test]
fn detached_start_adopts_existing_same_project_server_without_owning_it() {
  let fixture = Fixture::new();
  let external = ExternalServer::start(&fixture);
  let mut command = fixture.api(&["start", "--json", "--tailscale-cli"]);
  command
    .env_remove("PORTHMEUS_PUBLISHER")
    .arg(fixture.directory.join("tailscale"))
    .args(["--idle-timeout", "0", "--timeout", "5s"])
    .arg(&external.script)
    .arg("dev");
  let started = json_output(command, 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  assert_eq!(started["reused"], false);
  assert_eq!(
    started["session"]["primary_route"]["local_port"],
    serde_json::json!(external.port)
  );
  let url = started["session"]["primary_route"]["url"]
    .as_str()
    .expect("published URL");
  let authority = url.trim_start_matches("https://").trim_end_matches('/');
  let response = fixture.request(authority, Some(&format!("https://{authority}")));
  assert!(response.contains("200 OK"), "{response}");
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("launch marker"),
    "launch\n"
  );
  assert!(running(external.pid()), "adopted server is live");
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  fixture.assert_clean(false);
  assert!(
    running(external.pid()),
    "stop only unpublishes the adopted server"
  );
}

#[test]
fn idle_expiry_stops_owned_tree_and_removes_routes() {
  let fixture = Fixture::new();
  let mut process = Process::start(fixture.command("0.4s", true));
  process.ready();
  assert!(process.wait().success());
  wait_until(|| process.output().contains("idle timeout reached"));
  fixture.assert_clean(true);
}

#[test]
fn authorized_requests_extend_idle_but_rejected_requests_do_not() {
  let fixture = Fixture::new();
  let mut process = Process::start(fixture.command("0.6s", false));
  let url = process.ready();
  let authority = url.trim_start_matches("https://").trim_end_matches('/');
  for _ in 0..4 {
    assert!(fixture
      .request(authority, Some(&format!("https://{authority}")))
      .contains("200 OK"));
    std::thread::sleep(Duration::from_millis(200));
    assert!(process.child.try_wait().expect("still alive").is_none());
  }
  assert!(fixture.request("evil.example", None).contains("403"));
  assert!(fixture
    .request(authority, Some("https://evil.example"))
    .contains("403"));
  assert!(process.wait().success());
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn websocket_pings_do_not_prevent_idle_expiry() {
  let fixture = Fixture::new();
  let mut process = Process::start(fixture.command("0.5s", false));
  let url = process.ready();
  let authority = url.trim_start_matches("https://").trim_end_matches('/');
  let mut socket = TcpStream::connect(fixture.bridge()).expect("websocket connection");
  write!(
    socket,
    "GET / HTTP/1.1\r\nHost: {authority}\r\nOrigin: https://{authority}\r\n\
     Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
  )
  .expect("upgrade request");
  socket
    .set_read_timeout(Some(Duration::from_secs(2)))
    .expect("bounded websocket read");
  let mut socket = BufReader::new(socket);
  let mut status = String::new();
  if socket.read_line(&mut status).expect("upgrade status") == 0 {
    let exit = process.wait();
    panic!(
      "proxy closed before the 101 handshake ({exit}): {}",
      process.output()
    );
  }
  assert_eq!(
    status.split_ascii_whitespace().nth(1),
    Some("101"),
    "{status}"
  );
  let mut headers = String::new();
  loop {
    let mut line = String::new();
    assert!(
      socket.read_line(&mut line).expect("upgrade header") > 0,
      "truncated upgrade response"
    );
    if line == "\r\n" {
      break;
    }
    headers.push_str(&line);
  }
  assert!(headers
    .to_ascii_lowercase()
    .contains("upgrade: websocket\r\n"));
  let deadline = Instant::now() + Duration::from_secs(2);
  let mut pings = 0;
  loop {
    assert!(
      Instant::now() < deadline,
      "WebSocket pings prevented idle expiry"
    );
    let mut frame = [0u8; 2];
    match socket.read_exact(&mut frame) {
      Ok(()) => {
        assert_eq!(frame, [0x89, 0], "backend sends valid empty ping frames");
        pings += 1;
      }
      Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => break,
      Err(error) => panic!("WebSocket did not close after idle expiry: {error}"),
    }
  }
  assert!(
    pings >= 2,
    "continuous backend ping traffic crossed the proxy"
  );
  assert!(process.wait().success());
  wait_until(|| process.output().contains("idle timeout reached"));
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn signals_clean_owned_tree_and_routes() {
  for signal in [libc::SIGINT, libc::SIGTERM] {
    let fixture = Fixture::new();
    let mut process = Process::start(fixture.command("0", true));
    process.ready();
    assert_eq!(
      unsafe { libc::kill(process.child.id() as libc::pid_t, signal) },
      0
    );
    assert_eq!(process.wait().code(), Some(128 + signal));
    fixture.assert_clean(true);
  }
}

#[test]
fn child_exit_preserves_status_and_cleans_routes() {
  for code in [0, 7] {
    let fixture = Fixture::new();
    let mut command = fixture.command("0", false);
    let gate = fixture.child_gate(&mut command);
    let mut process = Process::start(command);
    process.ready();
    let mut child = accept_child(&gate);
    child.write_all(&[code as u8]).expect("release child exit");
    assert_eq!(process.wait().code(), Some(code));
    fixture.assert_clean(false);
  }
}

#[test]
fn hard_kill_guardians_remove_orphans_and_release_session_lock() {
  let fixture = Fixture::new();
  let mut process = Process::start(fixture.command("0", true));
  process.ready();
  process.child.kill().expect("hard kill supervisor");
  process.wait();
  fixture.prune_registry();
  fixture.assert_clean(true);
  let mut replacement = Process::start(fixture.command("0.4s", true));
  replacement.ready();
  assert!(replacement.wait().success());
  fixture.assert_clean(true);
}

#[test]
fn duplicate_launch_reuses_ready_session_without_another_command() {
  let fixture = Fixture::new();
  let mut first = Process::start(fixture.command("0", true));
  let url = first.ready();
  let mut duplicate = Process::start(fixture.command("0.4s", true));
  assert_eq!(duplicate.ready(), url);
  assert!(duplicate.wait().success());
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("launch marker"),
    "launch\n"
  );
  assert!(first
    .child
    .try_wait()
    .expect("original still alive")
    .is_none());
  unsafe {
    libc::kill(first.child.id() as libc::pid_t, libc::SIGTERM);
  }
  first.wait();
  fixture.assert_clean(true);
}

#[test]
fn duplicate_startup_reports_actionable_error_without_another_command() {
  let fixture = Fixture::new();
  let mut command = fixture.command("0", true);
  command.env("FAKE_HOLD_SERVE", "1");
  let mut first = Process::start(command);
  wait_until(|| fixture.directory.join("serve.pid").exists());
  let mut duplicate = Process::start(fixture.command("0", true));
  assert!(!duplicate.wait().success());
  wait_until(|| duplicate.output().contains("already starting or stopping"));
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("launch marker"),
    "launch\n"
  );
  unsafe {
    libc::kill(first.child.id() as libc::pid_t, libc::SIGTERM);
  }
  first.wait();
  fixture.assert_clean(true);
}

#[test]
fn target_only_duplicate_and_hard_kill_never_stop_external_server() {
  let fixture = Fixture::new();
  let mut first = Process::start(fixture.command("0", false));
  let url = first.ready();
  let mut duplicate = Process::start(fixture.command("0", false));
  assert_eq!(duplicate.ready(), url);
  assert!(duplicate.wait().success());
  first.child.kill().expect("hard kill attachment");
  first.wait();
  fixture.prune_registry();
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
  let mut backend =
    TcpStream::connect(("127.0.0.1", fixture.port)).expect("external server still listens");
  backend
    .write_all(b"GET / HTTP/1.0\r\n\r\n")
    .expect("backend request");
  let mut response = String::new();
  backend
    .read_to_string(&mut response)
    .expect("backend response");
  assert!(response.contains("200 OK"));
}

#[test]
fn legacy_published_session_is_reused_without_restarting_it() {
  let fixture = Fixture::new();
  let registry = fixture.directory.join("porthmeus");
  fs::create_dir(&registry).expect("legacy registry");
  let command = "sh -c echo launch >> launches; echo $$ > leader.pid; \
                 sleep 60 & echo $! > descendant.pid; wait";
  let mut owner_command = Command::new("sleep");
  owner_command.arg("60").current_dir(&fixture.directory);
  let owner = Process::start(owner_command);
  let url = format!("https://fixture.ts.net:{}/", fixture.port);
  fs::write(
    registry.join(format!("routes-{}.json", owner.child.id())),
    serde_json::to_vec(&serde_json::json!({
      "pid": owner.child.id(),
      "command": command,
      "routes": [{"local_port": fixture.port, "url": url}]
    }))
    .expect("legacy record JSON"),
  )
  .expect("legacy record");
  let mut duplicate = Process::start(fixture.command("0", true));
  assert_eq!(duplicate.ready(), url);
  assert!(duplicate.wait().success());
  assert!(!fixture.directory.join("launches").exists());
  assert!(running(owner.child.id()));
}

#[test]
fn force_fallback_stops_signal_ignoring_descendants() {
  let fixture = Fixture::new();
  let mut command = fixture.command("0.4s", false);
  command.args([
    "sh",
    "-c",
    "trap '' TERM; echo $$ > leader.pid; sleep 60 & echo $! > descendant.pid; wait",
  ]);
  let mut process = Process::start(command);
  process.ready();
  assert!(process.wait().success());
  fixture.assert_clean(true);
}

#[test]
fn idle_countdown_starts_only_after_route_readiness() {
  let fixture = Fixture::new();
  let mut command = fixture.command("0.4s", false);
  command.env("FAKE_START_DELAY", "0.8");
  let mut process = Process::start(command);
  let url = process.ready();
  let authority = url.trim_start_matches("https://").trim_end_matches('/');
  assert!(fixture.request(authority, None).contains("200 OK"));
  assert!(process.wait().success());
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn startup_deadline_remains_independent_of_idle_expiry() {
  let fixture = Fixture::new();
  let mut command = fixture.command("0.2s", false);
  command
    .env("FAKE_HOLD_SERVE", "1")
    .args(["--timeout", "2s"]);
  let mut process = Process::start(command);
  assert!(!process.wait().success());
  wait_until(|| process.output().contains("startup timed out"));
  fixture.assert_clean(false);
}

impl Fixture {
  fn api(&self, arguments: &[&str]) -> Command {
    let mut command = Command::new(porthmeus_bin());
    command
      .current_dir(&self.directory)
      .env("XDG_RUNTIME_DIR", &self.directory)
      .env("FAKE_STATE", &self.directory)
      .env_remove("PORTHMEUS_IGNORE")
      .args(arguments);
    command
  }

  fn detached(&self, owned: bool) -> Command {
    let foreground = self.command("0", owned);
    let mut command = self.api(&["start", "--json"]);
    command.args(foreground.get_args());
    command
  }
}

#[test]
fn localhost_ipv4_only_target_is_ready_and_actually_forwards_http() {
  let fixture = Fixture::new();
  let mut command = fixture.api(&["start", "--json"]);
  command.args([
    "--tailscale-cli",
    fixture
      .directory
      .join("tailscale")
      .to_str()
      .expect("CLI path"),
    "--target",
    &format!("http://localhost:{}", fixture.port),
    "--idle-timeout",
    "0",
  ]);
  let started = json_output(command, 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  assert_eq!(started["schema_version"], 1);
  let url = started["session"]["primary_route"]["url"]
    .as_str()
    .expect("ready URL");
  let authority = url.trim_start_matches("https://").trim_end_matches('/');
  let response = fixture.request(authority, Some(&format!("https://{authority}")));
  assert!(response.starts_with("HTTP/1.0 200 OK\r\n"), "{response}");
  assert!(response.ends_with("\r\n\r\nok"), "{response}");
  let stopped = json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  assert_eq!(stopped["schema_version"], 1);
  fixture.assert_clean(false);
  assert!(
    running(fixture.backend.child.id()),
    "external backend is not owned"
  );
}

fn json_output(mut command: Command, expected_code: i32) -> serde_json::Value {
  let output = command.output().expect("machine command");
  assert_eq!(
    output.status.code(),
    Some(expected_code),
    "stderr: {}; stdout: {}",
    String::from_utf8_lossy(&output.stderr),
    String::from_utf8_lossy(&output.stdout)
  );
  serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
    panic!(
      "stdout must contain exactly one JSON document: {error}; {:?}",
      output.stdout
    )
  })
}

struct ManagedSession {
  directory: PathBuf,
  id: String,
}

impl ManagedSession {
  fn remember(fixture: &Fixture, session: &serde_json::Value) -> Self {
    Self {
      directory: fixture.directory.clone(),
      id: session["session_id"].as_str().expect("session id").into(),
    }
  }
}

impl Drop for ManagedSession {
  fn drop(&mut self) {
    let _ = Command::new(porthmeus_bin())
      .args(["stop", &self.id, "--json"])
      .env("XDG_RUNTIME_DIR", &self.directory)
      .output();
  }
}

#[test]
fn detached_json_reports_exact_identity_routes_and_reuses_ready_session() {
  let fixture = Fixture::new();
  let started = json_output(fixture.detached(true), 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  assert_eq!(started["schema_version"], 1);
  assert_eq!(started["reused"], false);
  let session = &started["session"];
  assert_eq!(
    session["cwd"],
    serde_json::json!(fixture.directory.canonicalize().expect("canonical cwd"))
  );
  let expected: Vec<_> = fixture
    .command("0", true)
    .get_args()
    .map(|argument| argument.to_string_lossy().into_owned())
    .collect();
  let command_start = expected
    .iter()
    .position(|argument| argument == "sh")
    .expect("child command");
  assert_eq!(
    session["command"],
    serde_json::json!(&expected[command_start..])
  );
  assert_eq!(session["primary_route"]["local_port"], fixture.port);
  assert_eq!(
    session["primary_route"]["url"],
    format!("https://fixture.ts.net:{}/", fixture.port)
  );
  assert!(session["helper_routes"].is_array());
  assert!(
    session.get("identity").is_none(),
    "internal lock key is not part of the public schema"
  );
  let log = PathBuf::from(session["log_path"].as_str().expect("managed log"));
  assert!(log.exists());
  let reused = json_output(fixture.detached(true), 0);
  assert_eq!(reused["reused"], true);
  assert_eq!(reused["session"]["session_id"], managed.id);
  let alias = fixture.directory.join("same-project");
  std::os::unix::fs::symlink(&fixture.directory, &alias).expect("canonical cwd alias");
  let mut aliased = fixture.detached(true);
  aliased.current_dir(alias);
  assert_eq!(json_output(aliased, 0)["session"]["session_id"], managed.id);
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("launch count"),
    "launch\n"
  );
  let listed = json_output(fixture.api(&["list", "--json"]), 0);
  assert_eq!(listed["schema_version"], 1);
  assert_eq!(listed["sessions"], serde_json::json!([session]));
  let selected = json_output(
    fixture.api(&["url", &fixture.port.to_string(), "--json"]),
    0,
  );
  assert_eq!(selected, listed);
  let missing = json_output(fixture.api(&["url", "0", "--json"]), 0);
  assert_eq!(missing["sessions"], serde_json::json!([]));
  let stopped = json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  assert_eq!(
    stopped,
    serde_json::json!({"schema_version": 1, "session_id": managed.id, "stopped": true})
  );
  assert!(!log.exists(), "stop confirms managed-log cleanup");
  fixture.assert_clean(true);
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"],
    serde_json::json!([])
  );
}

#[test]
fn detached_duplicate_waits_for_starting_foreground_owner() {
  let fixture = Fixture::new();
  let mut command = fixture.command("0", true);
  command.env("FAKE_START_DELAY", "0.5");
  let mut foreground = Process::start(command);
  wait_until(|| fixture.directory.join("serve.pid").exists());
  let started = json_output(fixture.detached(true), 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  assert_eq!(started["reused"], true);
  assert!(started["session"]["log_path"].is_null());
  assert_eq!(
    foreground.ready(),
    started["session"]["primary_route"]["url"]
      .as_str()
      .expect("URL")
  );
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("launch count"),
    "launch\n"
  );
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  foreground.wait();
  fixture.assert_clean(true);
}

#[test]
fn concurrent_detached_starts_launch_one_command_and_share_identity() {
  let fixture = Fixture::new();
  let mut first_command = fixture.detached(true);
  first_command.env("FAKE_START_DELAY", "0.3");
  let mut first = first_command
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .expect("first launcher");
  wait_until(|| fixture.directory.join("serve.pid").exists());
  let second = json_output(fixture.detached(true), 0);
  let managed = ManagedSession::remember(&fixture, &second["session"]);
  let mut first_body = String::new();
  first
    .stdout
    .take()
    .expect("first stdout")
    .read_to_string(&mut first_body)
    .expect("first JSON");
  assert!(first.wait().expect("first launcher exit").success());
  let first: serde_json::Value = serde_json::from_str(&first_body).expect("one first result");
  assert_eq!(first["session"]["session_id"], managed.id);
  assert_eq!(second["reused"], true);
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("launch count"),
    "launch\n"
  );
}

#[test]
fn identical_commands_in_unrelated_directories_are_not_reused() {
  let first = Fixture::new();
  let second = Fixture::new();
  let mut foreground = Process::start(first.command("0", true));
  foreground.ready();
  let mut command = second.detached(true);
  // Both clients see the same registry, but cwd remains part of identity.
  command.env("XDG_RUNTIME_DIR", &first.directory);
  let started = json_output(command, 0);
  let managed = ManagedSession {
    directory: first.directory.clone(),
    id: started["session"]["session_id"]
      .as_str()
      .expect("second id")
      .into(),
  };
  assert_eq!(started["reused"], false);
  assert_eq!(
    started["session"]["cwd"],
    serde_json::json!(second.directory.canonicalize().expect("second cwd"))
  );
  assert!(first.directory.join("launches").exists());
  assert!(second.directory.join("launches").exists());
  json_output(first.api(&["stop", &managed.id, "--json"]), 0);
  assert!(foreground
    .child
    .try_wait()
    .expect("first owner remains")
    .is_none());
  unsafe {
    libc::kill(foreground.child.id() as libc::pid_t, libc::SIGTERM);
  }
  foreground.wait();
  first.assert_clean(true);
}

#[test]
fn detached_session_survives_sighup_and_stop_preserves_external_target() {
  let fixture = Fixture::new();
  let mut command = fixture.detached(false);
  command.args(["sh", "-c", "echo $PPID > supervisor.pid; sleep 60"]);
  let started = json_output(command, 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  wait_until(|| fixture.directory.join("supervisor.pid").exists());
  let guardian = read_pid(&fixture.directory.join("supervisor.pid"));
  // The command's parent is its guardian, not the supervisor. Read the
  // supervisor from its lifetime-lock record instead of assuming PID layout.
  assert!(running(guardian));
  let locks = fixture
    .directory
    .join(format!("porthmeus-sessions-{}", unsafe { libc::geteuid() }));
  let record: serde_json::Value = fs::read_dir(locks)
    .expect("locks")
    .map(|entry| {
      serde_json::from_slice(&fs::read(entry.expect("lock entry").path()).expect("lock record"))
        .expect("record JSON")
    })
    .next()
    .expect("one owner");
  let supervisor = record["pid"].as_u64().expect("supervisor pid") as libc::pid_t;
  assert_eq!(
    unsafe { libc::getsid(supervisor) },
    supervisor,
    "detached supervisor owns a new terminal-independent session"
  );
  unsafe {
    libc::kill(supervisor, libc::SIGHUP);
  }
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"][0]["session_id"],
    managed.id
  );
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  fixture.assert_clean(false);
  assert!(
    running(fixture.backend.child.id()),
    "external server is never owned by an attachment"
  );
  assert!(TcpStream::connect(("127.0.0.1", fixture.port)).is_ok());
}

#[test]
fn startup_failure_is_one_json_error_with_child_log_tail() {
  let fixture = Fixture::new();
  let mut command = fixture.api(&["start", "--json", "--timeout", "2s", "--tailscale-cli"]);
  command.arg(fixture.directory.join("tailscale")).args([
    "sh",
    "-c",
    "printf child-startup-diagnostic >&2; exit 7",
  ]);
  let failed = json_output(command, 1);
  assert_eq!(failed["schema_version"], 1);
  assert_eq!(failed["error"]["code"], "startup_failed", "{failed}");
  assert!(failed["error"]["logs"]
    .as_str()
    .expect("log tail")
    .contains("child-startup-diagnostic"));
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"],
    serde_json::json!([])
  );
  let directory = fixture
    .directory
    .join(format!("porthmeus-control-{}", unsafe { libc::geteuid() }));
  assert!(!fs::read_dir(directory)
    .expect("private state")
    .any(|entry| entry
      .expect("state entry")
      .path()
      .extension()
      .is_some_and(|extension| extension == "log")));
}

#[test]
fn managed_logs_are_bounded_and_removed_after_hard_kill() {
  let fixture = Fixture::new();
  let mut command = fixture.detached(false);
  command.args([
    "sh",
    "-c",
    "head -c 200000 /dev/zero | tr '\\000' x; printf final-log-marker; sleep 60",
  ]);
  let started = json_output(command, 0);
  let _managed = ManagedSession::remember(&fixture, &started["session"]);
  let log = PathBuf::from(started["session"]["log_path"].as_str().expect("log path"));
  wait_until(|| {
    fs::read(&log).is_ok_and(|bytes| {
      bytes
        .windows(b"final-log-marker".len())
        .any(|window| window == b"final-log-marker")
    })
  });
  assert!(fs::metadata(&log).expect("bounded log").len() <= 65536);
  let locks = fixture
    .directory
    .join(format!("porthmeus-sessions-{}", unsafe { libc::geteuid() }));
  let record: serde_json::Value = fs::read_dir(locks)
    .expect("locks")
    .map(|entry| {
      serde_json::from_slice(&fs::read(entry.expect("lock entry").path()).expect("lock record"))
        .expect("record JSON")
    })
    .next()
    .expect("one owner");
  unsafe {
    libc::kill(
      record["pid"].as_u64().expect("supervisor pid") as libc::pid_t,
      libc::SIGKILL,
    );
  }
  wait_until(|| !log.exists());
  let listed = json_output(fixture.api(&["list", "--json"]), 0);
  assert!(listed["sessions"]
    .as_array()
    .expect("session array")
    .is_empty());
  fixture.prune_registry();
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn actual_log_collector_never_retires_an_endpoint_it_does_not_own() {
  use std::os::unix::process::CommandExt;

  enum Replacement {
    Regular,
    Symlink,
    Socket,
  }
  struct Collector(Child);
  impl Drop for Collector {
    fn drop(&mut self) {
      let _ = self.0.kill();
      let _ = self.0.wait();
    }
  }
  for replacement in [
    Replacement::Regular,
    Replacement::Symlink,
    Replacement::Socket,
  ] {
    let fixture = Fixture::new();
    let control = fixture
      .directory
      .join(format!("porthmeus-control-{}", unsafe { libc::geteuid() },));
    fs::create_dir(&control).expect("private collector state");
    fs::set_permissions(&control, fs::Permissions::from_mode(0o700)).expect("private state mode");
    let id = "22222222222222222222222222222222";
    let log_path = control.join(format!("{id}.log"));
    let lease = fs::OpenOptions::new()
      .read(true)
      .write(true)
      .create_new(true)
      .mode(0o600)
      .open(&log_path)
      .expect("precreated capture");
    let mut retained = fs::File::open(&log_path).expect("independent retained capture");
    assert_eq!(
      unsafe { libc::flock(lease.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
      0,
    );
    let endpoint = control.join(format!("{id}.sock"));
    let target = control.join("foreign.data");
    fs::write(&target, b"foreign endpoint").expect("foreign file");
    let listener = match replacement {
      Replacement::Regular => {
        fs::write(&endpoint, b"foreign endpoint").expect("replacement endpoint file");
        None
      }
      Replacement::Symlink => {
        std::os::unix::fs::symlink(&target, &endpoint).expect("replacement endpoint symlink");
        None
      }
      Replacement::Socket => Some(
        std::os::unix::net::UnixListener::bind(&endpoint).expect("replacement endpoint socket"),
      ),
    };
    let (completion, inherited) =
      std::os::unix::net::UnixStream::pair().expect("collector lifetime");
    let inherited_fd = inherited.as_raw_fd().to_string();
    let mut command = fixture.api(&["--porthmeus-log", id, &inherited_fd]);
    command
      .stdin(Stdio::piped())
      .stdout(Stdio::from(lease))
      .stderr(Stdio::null());
    unsafe {
      command.pre_exec(move || {
        if libc::fcntl(inherited.as_raw_fd(), libc::F_SETFD, 0) < 0 {
          return Err(std::io::Error::last_os_error());
        }
        Ok(())
      });
    }
    let mut collector = Collector(command.spawn().expect("actual collector process"));
    drop(command);
    let mut input = collector.0.stdin.take().expect("collector input");
    input
      .write_all(b"collector-final-tail")
      .expect("collector diagnostic");
    drop(input);
    drop(completion);
    assert!(collector.0.wait().expect("collector completion").success());
    assert!(!log_path.exists(), "collector retires its own capture");
    let mut tail = String::new();
    retained
      .read_to_string(&mut tail)
      .expect("retained final tail");
    assert_eq!(tail, "collector-final-tail");
    if let Some(listener) = listener {
      drop(std::os::unix::net::UnixStream::connect(&endpoint).expect("foreign endpoint survives"));
      listener
        .set_nonblocking(true)
        .expect("bounded foreign acceptance");
      wait_until(|| listener.accept().is_ok());
    } else {
      assert_eq!(
        fs::read(&endpoint).expect("foreign endpoint survives"),
        b"foreign endpoint"
      );
    }
    assert!(
      running(fixture.backend.child.id()),
      "external server is untouched"
    );
  }
}

#[test]
fn stop_rejects_missing_stale_and_traversal_ids_without_touching_other_sessions() {
  let fixture = Fixture::new();
  let started = json_output(fixture.detached(false), 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  let missing = json_output(
    fixture.api(&["stop", "00000000000000000000000000000000", "--json"]),
    3,
  );
  assert_eq!(missing["error"]["code"], "not_found");
  let invalid = json_output(fixture.api(&["stop", "../elsewhere", "--json"]), 2);
  assert_eq!(invalid["error"]["code"], "usage");
  let directory = fixture
    .directory
    .join(format!("porthmeus-control-{}", unsafe { libc::geteuid() }));
  let stale = "11111111111111111111111111111111";
  let socket = directory.join(format!("{stale}.sock"));
  let listener = std::os::unix::net::UnixListener::bind(&socket).expect("stale endpoint");
  fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).expect("private stale endpoint");
  drop(listener);
  assert_eq!(
    json_output(fixture.api(&["stop", stale, "--json"]), 3)["error"]["code"],
    "not_found"
  );
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"][0]["session_id"],
    managed.id
  );
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  assert_eq!(
    json_output(fixture.api(&["stop", &managed.id, "--json"]), 3)["error"]["code"],
    "not_found"
  );
  fixture.assert_clean(false);
}

#[test]
fn control_state_refuses_symlink_directories() {
  let fixture = Fixture::new();
  let outside = fixture.directory.join("outside");
  fs::create_dir(&outside).expect("outside directory");
  let control = fixture
    .directory
    .join(format!("porthmeus-control-{}", unsafe { libc::geteuid() }));
  std::os::unix::fs::symlink(&outside, &control).expect("malicious state symlink");
  let rejected = json_output(fixture.api(&["list", "--json"]), 1);
  assert_eq!(rejected["error"]["code"], "state_unavailable");
  assert_eq!(fs::read_dir(outside).expect("outside state").count(), 0);
}

#[test]
fn long_runtime_directory_keeps_control_reachable_with_short_private_paths() {
  let fixture = Fixture::new();
  let runtime = fixture.directory.join("long-runtime-directory-".repeat(8));
  fs::create_dir(&runtime).expect("long runtime directory");
  let mut command = fixture.detached(false);
  command.env("XDG_RUNTIME_DIR", &runtime);
  let started = json_output(command, 0);
  let managed = ManagedSession {
    directory: runtime.clone(),
    id: started["session"]["session_id"]
      .as_str()
      .expect("id")
      .into(),
  };
  let log = PathBuf::from(started["session"]["log_path"].as_str().expect("log path"));
  assert!(
    log.as_os_str().len() < 104,
    "portable Unix socket path budget"
  );
  let mut list = fixture.api(&["list", "--json"]);
  list.env("XDG_RUNTIME_DIR", &runtime);
  assert_eq!(
    json_output(list, 0)["sessions"][0]["session_id"],
    managed.id
  );
  let mut stop = fixture.api(&["stop", &managed.id, "--json"]);
  stop.env("XDG_RUNTIME_DIR", &runtime);
  json_output(stop, 0);
  assert!(!log.exists());
  wait_until(|| {
    !fixture.directory.join("route.ready").exists()
      && !fixture.directory.join("route.json").exists()
  });
  // Short fallback state belongs to this isolated runtime, not a user's live
  // runtime directory. Only its deliberately persistent lock file remains.
  fs::remove_dir_all(log.parent().expect("private fallback directory"))
    .expect("remove isolated short state");
}

#[test]
fn machine_start_reports_legacy_reuse_without_fabricating_control_or_starting_child() {
  let fixture = Fixture::new();
  let registry = fixture.directory.join("porthmeus");
  fs::create_dir(&registry).expect("legacy registry");
  let foreground = fixture.command("0", true);
  let child: Vec<_> = foreground
    .get_args()
    .skip_while(|argument| *argument != "sh")
    .map(|argument| argument.to_string_lossy().into_owned())
    .collect();
  let mut owner_command = Command::new("sleep");
  owner_command.arg("60").current_dir(&fixture.directory);
  let owner = Process::start(owner_command);
  let url = format!("https://fixture.ts.net:{}/", fixture.port);
  fs::write(
    registry.join(format!("routes-{}.json", owner.child.id())),
    serde_json::to_vec(&serde_json::json!({
        "pid": owner.child.id(),
        "command": child.join(" "),
        "routes": [{"local_port": fixture.port, "url": url}],
    }))
    .expect("legacy JSON"),
  )
  .expect("legacy record");
  let rejected = json_output(fixture.detached(true), 1);
  assert_eq!(rejected["error"]["code"], "legacy_session");
  let message = rejected["error"]["message"]
    .as_str()
    .expect("legacy guidance");
  assert!(message.contains(&url));
  assert!(message.contains("restart"));
  assert!(rejected.get("session").is_none());
  assert!(!fixture.directory.join("launches").exists());
  assert!(running(owner.child.id()));
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"],
    serde_json::json!([])
  );
  let output = fixture.api(&["url"]).output().expect("legacy plain URL");
  assert!(output.status.success());
  assert_eq!(
    String::from_utf8(output.stdout).expect("URL output").trim(),
    url
  );
}

#[test]
fn unavailable_explicit_target_is_not_reported_ready_and_cleans_only_attachment() {
  let fixture = Fixture::new();
  let listener = TcpListener::bind("127.0.0.1:0").expect("unused target port");
  let port = listener.local_addr().expect("unused address").port();
  drop(listener);
  let mut command = fixture.api(&[
    "start",
    "--json",
    "--timeout",
    "1s",
    "--idle-timeout",
    "0",
    "--tailscale-cli",
  ]);
  command
    .arg(fixture.directory.join("tailscale"))
    .args(["--target", &format!("http://127.0.0.1:{port}")]);
  let rejected = json_output(command, 4);
  assert_eq!(rejected["error"]["code"], "startup_timeout");
  assert!(rejected.get("session").is_none());
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"],
    serde_json::json!([])
  );
}

#[test]
fn detached_route_readiness_failure_includes_child_logs_and_does_not_detach_orphan() {
  let fixture = Fixture::new();
  let mut command = fixture.api(&["start", "--json", "--timeout", "2s", "--tailscale-cli"]);
  command
    .arg(fixture.directory.join("tailscale"))
    .arg(std::env::current_exe().expect("server fixture executable"))
    .args(["--exact", "server_fixture", "--nocapture"])
    .env(
      "PORTHMEUS_SERVER_FIXTURE",
      fixture.directory.join("owned.port"),
    )
    .env("PORTHMEUS_SERVER_LOG", "waiting-for-route")
    .env("FAKE_HOLD_SERVE", "1");
  // Discovery cannot succeed until the real child has emitted its diagnostic
  // and started answering HTTP; only then does the held publication time out.
  let rejected = json_output(command, 4);
  assert_eq!(rejected["error"]["code"], "startup_timeout");
  assert!(rejected["error"]["logs"]
    .as_str()
    .expect("logs")
    .contains("waiting-for-route"));
  fixture.assert_clean(false);
  let port: u16 = fs::read_to_string(fixture.directory.join("owned.port"))
    .expect("owned port")
    .parse()
    .expect("port number");
  wait_until(|| TcpStream::connect(("127.0.0.1", port)).is_err());
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn restarted_session_has_a_new_identity_and_old_stop_cannot_touch_it() {
  let fixture = Fixture::new();
  let first = json_output(fixture.detached(false), 0);
  let first = ManagedSession::remember(&fixture, &first["session"]);
  json_output(fixture.api(&["stop", &first.id, "--json"]), 0);
  let second = json_output(fixture.detached(false), 0);
  let second = ManagedSession::remember(&fixture, &second["session"]);
  assert_ne!(
    first.id, second.id,
    "identity is a generation, not a reused PID"
  );
  assert_eq!(
    json_output(fixture.api(&["stop", &first.id, "--json"]), 3)["error"]["code"],
    "not_found"
  );
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"][0]["session_id"],
    second.id
  );
  json_output(fixture.api(&["stop", &second.id, "--json"]), 0);
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn plain_detached_start_prints_url_before_any_child_output() {
  let fixture = Fixture::new();
  let foreground = fixture.command("0", false);
  let mut command = fixture.api(&["start"]);
  command.args(foreground.get_args()).args([
    "sh",
    "-c",
    "echo child-stdout; echo child-stderr >&2; sleep 60",
  ]);
  let output = command.output().expect("plain detached start");
  assert!(output.status.success());
  let listed = json_output(fixture.api(&["list", "--json"]), 0);
  let managed = ManagedSession::remember(&fixture, &listed["sessions"][0]);
  let stdout = String::from_utf8(output.stdout).expect("plain URL");
  assert_eq!(
    stdout.trim(),
    listed["sessions"][0]["primary_route"]["url"]
      .as_str()
      .expect("app URL")
  );
  let logs = fs::read_to_string(
    listed["sessions"][0]["log_path"]
      .as_str()
      .expect("managed log"),
  )
  .expect("child logs");
  assert!(logs.contains("child-stdout"));
  assert!(logs.contains("child-stderr"));
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  fixture.assert_clean(false);
}

#[test]
fn verbose_serve_failure_keeps_bounded_terminal_diagnostics_and_cleans_collectors() {
  let fixture = Fixture::new();
  let mut command = fixture.detached(false);
  command
    .env("FAKE_SERVE_NOISE", "1")
    .env("FAKE_SERVE_FAIL", "1");
  let failed = json_output(command, 1);
  assert_eq!(failed["error"]["code"], "startup_failed");
  let logs = failed["error"]["logs"]
    .as_str()
    .expect("bounded Serve diagnostics");
  assert!(logs.len() <= 65536);
  assert!(logs.contains("final-serve-diagnostic"));
  assert!(logs.contains("terminal-serve-error"));
  assert!(
    !logs.contains("dropped-diagnostic-prefix"),
    "only the diagnostic tail is retained"
  );
  fixture.assert_clean(false);
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 0)["sessions"],
    serde_json::json!([])
  );
}

#[test]
fn verbose_serve_conflict_tail_still_triggers_retry_then_precise_cleanup() {
  let fixture = Fixture::new();
  let mut command = fixture.detached(false);
  command
    .env("FAKE_SERVE_NOISE", "1")
    .env("FAKE_SERVE_CONFLICT_ONCE", "1");
  let started = json_output(command, 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  assert_eq!(
    fs::read_to_string(fixture.directory.join("serve-attempts")).expect("Serve retries"),
    "attempt\nattempt\n"
  );
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn detached_writer_fixture() {
  let Some(directory) = std::env::var_os("PORTHMEUS_DETACHED_WRITER_FIXTURE") else {
    return;
  };
  let directory = PathBuf::from(directory);
  if std::env::var_os("PORTHMEUS_IS_DETACHED_WRITER").is_some() {
    fs::write(
      directory.join("escaped.pid"),
      std::process::id().to_string(),
    )
    .expect("writer identity");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !directory.join("escaped.stop").exists() && Instant::now() < deadline {
      std::thread::sleep(Duration::from_millis(10));
    }
    fs::write(directory.join("escaped.done"), b"done").expect("writer completion");
    return;
  }
  let mut command = Command::new(std::env::current_exe().expect("fixture executable"));
  command
    .args(["--exact", "detached_writer_fixture", "--nocapture"])
    .env("PORTHMEUS_IS_DETACHED_WRITER", "1");
  unsafe {
    use std::os::unix::process::CommandExt;
    command.pre_exec(|| {
      if libc::setsid() < 0 {
        return Err(std::io::Error::last_os_error());
      }
      Ok(())
    });
  }
  command
    .spawn()
    .expect("escaped writer")
    .wait()
    .expect("writer exit");
}

struct EscapedWriter(PathBuf);

impl Drop for EscapedWriter {
  fn drop(&mut self) {
    let _ = fs::write(self.0.join("escaped.stop"), b"stop");
    if self.0.join("escaped.pid").exists() {
      let deadline = Instant::now() + Duration::from_secs(2);
      while !self.0.join("escaped.done").exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
      }
    }
  }
}

#[test]
fn managed_completion_cleans_logs_and_endpoint_without_killing_escaped_writer() {
  for hard_kill in [false, true] {
    let fixture = Fixture::new();
    let _writer = EscapedWriter(fixture.directory.clone());
    let mut command = fixture.detached(false);
    command
      .arg(std::env::current_exe().expect("fixture executable"))
      .args(["--exact", "detached_writer_fixture", "--nocapture"])
      .env("PORTHMEUS_DETACHED_WRITER_FIXTURE", &fixture.directory);
    let started = json_output(command, 0);
    let managed = ManagedSession::remember(&fixture, &started["session"]);
    wait_until(|| fixture.directory.join("escaped.pid").exists());
    let writer = read_pid(&fixture.directory.join("escaped.pid"));
    let log = PathBuf::from(
      started["session"]["log_path"]
        .as_str()
        .expect("managed log"),
    );
    let endpoint = log.with_extension("sock");
    if hard_kill {
      let locks = fixture
        .directory
        .join(format!("porthmeus-sessions-{}", unsafe { libc::geteuid() }));
      let record: serde_json::Value = fs::read_dir(locks)
        .expect("lifetime locks")
        .map(|entry| {
          serde_json::from_slice(&fs::read(entry.expect("lock entry").path()).expect("lock record"))
            .expect("session record")
        })
        .next()
        .expect("one owner");
      unsafe {
        libc::kill(
          record["pid"].as_u64().expect("supervisor pid") as libc::pid_t,
          libc::SIGKILL,
        );
      }
    } else {
      json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
    }
    if hard_kill {
      wait_until(|| !log.exists());
      let listed = json_output(fixture.api(&["list", "--json"]), 0);
      assert!(listed["sessions"]
        .as_array()
        .expect("session array")
        .is_empty());
    }
    wait_until(|| !log.exists() && !endpoint.exists());
    assert!(
      running(writer),
      "collector completion must not kill an escaped descendant"
    );
    assert!(!fixture.directory.join("escaped.done").exists());
    if hard_kill {
      fixture.prune_registry();
    }
    fixture.assert_clean(false);
    fs::write(fixture.directory.join("escaped.stop"), b"stop").expect("test-owned writer shutdown");
    wait_until(|| fixture.directory.join("escaped.done").exists());
  }
}

#[test]
fn owner_shutdown_does_not_depend_on_its_socket_path_or_synchronous_close_request() {
  let fixture = Fixture::new();
  let mut foreground = Process::start(fixture.command("0", false));
  foreground.ready();
  let listed = json_output(fixture.api(&["list", "--json"]), 0);
  let id = listed["sessions"][0]["session_id"]
    .as_str()
    .expect("foreground identity");
  let directory = fixture
    .directory
    .join(format!("porthmeus-control-{}", unsafe { libc::geteuid() }));
  let endpoint = directory.join(format!("{id}.sock"));
  let mut incomplete = std::os::unix::net::UnixStream::connect(&endpoint).expect("pending client");
  incomplete
    .write_all(format!("inspect {id}").as_bytes())
    .expect("incomplete frame");
  fs::remove_file(endpoint).expect("remove control pathname");
  unsafe {
    libc::kill(foreground.child.id() as libc::pid_t, libc::SIGTERM);
  }
  foreground.wait();
  incomplete
    .set_nonblocking(true)
    .expect("nonblocking closed client");
  match incomplete.read(&mut [0]) {
    Ok(0) => {}
    Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {}
    result => panic!("control lifetime did not close its pending client: {result:?}"),
  }
  fixture.assert_clean(false);
}

#[test]
fn malformed_or_unresponsive_control_is_an_error_not_an_empty_list() {
  for response in [Some(b"{".as_slice()), None] {
    let fixture = Fixture::new();
    let started = json_output(fixture.detached(false), 0);
    let managed = ManagedSession::remember(&fixture, &started["session"]);
    json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
    let directory = PathBuf::from(started["session"]["log_path"].as_str().expect("log path"));
    let endpoint = directory
      .parent()
      .expect("private directory")
      .join("22222222222222222222222222222222.sock");
    let listener =
      std::os::unix::net::UnixListener::bind(&endpoint).expect("fake control endpoint");
    fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).expect("private endpoint");
    let (release, released) = mpsc::channel();
    let thread = std::thread::spawn(move || {
      let (mut stream, _) = listener.accept().expect("control client");
      let mut request = Vec::new();
      stream.read_to_end(&mut request).expect("control request");
      match response {
        Some(response) => stream.write_all(response).expect("malformed response"),
        None => {
          let _ = released.recv_timeout(Duration::from_secs(3));
        }
      }
    });
    let failed = json_output(fixture.api(&["list", "--json"]), 1);
    assert_eq!(failed["error"]["code"], "control_unavailable");
    assert!(failed.get("sessions").is_none());
    let _ = release.send(());
    thread.join().expect("control server stopped");
  }
}

#[test]
fn a_regular_file_named_as_an_endpoint_is_preserved_and_reported_as_corrupt_state() {
  let fixture = Fixture::new();
  let started = json_output(fixture.detached(false), 0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  let log = PathBuf::from(started["session"]["log_path"].as_str().expect("log path"));
  let id = "33333333333333333333333333333333";
  let endpoint = log
    .parent()
    .expect("private directory")
    .join(format!("{id}.sock"));
  fs::write(&endpoint, b"not a socket").expect("unrelated regular file");
  assert_eq!(
    json_output(fixture.api(&["list", "--json"]), 1)["error"]["code"],
    "control_unavailable"
  );
  assert_eq!(
    json_output(fixture.api(&["stop", id, "--json"]), 1)["error"]["code"],
    "control_unavailable"
  );
  assert_eq!(
    fs::read(endpoint).expect("file was not deleted"),
    b"not a socket"
  );
}

#[test]
fn sole_http_error_status_fallback_gets_a_fresh_publication_budget() {
  for status in ["401 Unauthorized", "500 Internal Server Error"] {
    let fixture = Fixture::new();
    let owned_port = fixture.directory.join("owned.port");
    let mut command = fixture.api(&["start", "--json", "--timeout", "1s", "--tailscale-cli"]);
    command
      .arg(fixture.directory.join("tailscale"))
      .arg(std::env::current_exe().expect("server fixture executable"))
      .args(["--exact", "server_fixture", "--nocapture"])
      .env("PORTHMEUS_SERVER_FIXTURE", &owned_port)
      .env("PORTHMEUS_SERVER_STATUS", status);
    let started = json_output(command, 0);
    let managed = ManagedSession::remember(&fixture, &started["session"]);
    let port: u16 = fs::read_to_string(&owned_port)
      .expect("owned port")
      .parse()
      .expect("port number");
    assert_eq!(started["session"]["primary_route"]["local_port"], port);
    json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
    wait_until(|| TcpStream::connect(("127.0.0.1", port)).is_err());
    fixture.assert_clean(false);
  }
}

#[test]
fn stopping_unpublished_config_never_announces_a_route_or_stops_the_external_target() {
  let fixture = Fixture::new();
  let mut command = fixture.command("0", false);
  command.env("FAKE_HOLD_SERVE", "1");
  let mut foreground = Process::start(command);
  // Data before the commit marker is only a pending config, never readiness.
  wait_until(|| fixture.directory.join("route.json").exists());
  let listed = json_output(fixture.api(&["list", "--json"]), 0);
  let session = &listed["sessions"][0];
  assert!(session["primary_route"].is_null());
  let id = session["session_id"].as_str().expect("starting session id");
  json_output(fixture.api(&["stop", id, "--json"]), 0);
  assert_eq!(foreground.wait().code(), Some(128 + libc::SIGTERM));
  assert!(!foreground.finished_output().contains("Porthmeus URL:"));
  fixture.assert_clean(false);
  assert!(running(fixture.backend.child.id()));
}

#[test]
fn child_exit_four_remains_operational_even_when_cleanup_crosses_startup_budget() {
  let fixture = Fixture::new();
  let mut command = fixture.api(&["start", "--json", "--timeout", "1s", "--tailscale-cli"]);
  command
    .arg(fixture.directory.join("tailscale"))
    .args(["--target", &format!("http://127.0.0.1:{}", fixture.port)])
    .env("FAKE_HOLD_SERVE", "1")
    .env("FAKE_CLEANUP_DELAY", "2.2");
  let gate = fixture.child_gate(&mut command);
  let mut launcher = Process::start(command);
  let mut child = accept_child(&gate);
  wait_until(|| fixture.directory.join("serve.pid").exists());
  child
    .write_all(&[4])
    .expect("release child exit4 after Serve installs its trap");
  let failed = launcher.json(1);
  assert_eq!(failed["error"]["code"], "startup_failed");
  assert!(failed["error"]["logs"]
    .as_str()
    .expect("child logs")
    .contains("child-exit-4"));
  fixture.assert_clean(false);
}

fn accept_child(listener: &std::os::unix::net::UnixListener) -> std::os::unix::net::UnixStream {
  let mut stream = None;
  wait_until(|| match listener.accept() {
    Ok((accepted, _)) => {
      stream = Some(accepted);
      true
    }
    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
    Err(error) => panic!("accept child gate: {error}"),
  });
  let mut stream = stream.expect("child connected");
  assert_eq!(read_gate_byte(&mut stream), b'r');
  stream
}

fn read_gate_byte(stream: &mut std::os::unix::net::UnixStream) -> u8 {
  stream
    .set_nonblocking(true)
    .expect("nonblocking child gate");
  let mut byte = [0];
  wait_until(|| match stream.read(&mut byte) {
    Ok(0) => panic!("child gate closed before acknowledgment"),
    Ok(_) => true,
    Err(error)
      if matches!(
        error.kind(),
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
      ) =>
    {
      false
    }
    Err(error) => panic!("read child gate: {error}"),
  });
  byte[0]
}

#[test]
fn gated_child_fixture() {
  let Some(path) = std::env::var_os("PORTHMEUS_CHILD_GATE") else {
    return;
  };
  let mut stream = std::os::unix::net::UnixStream::connect(path).expect("parent gate");
  stream.write_all(b"r").expect("child ready acknowledgment");
  let code = read_gate_byte(&mut stream);
  eprintln!("child-exit-{code}");
  std::process::exit(i32::from(code));
}

struct DashboardPty {
  child: Child,
  master: fs::File,
  slave: fs::File,
  original: libc::termios,
  output: Vec<u8>,
}

impl DashboardPty {
  fn start(fixture: &Fixture, columns: u16, rows: u16) -> Self {
    use std::os::fd::FromRawFd;

    let mut master = -1;
    let mut slave = -1;
    let mut size = libc::winsize {
      ws_row: rows,
      ws_col: columns,
      ws_xpixel: 0,
      ws_ypixel: 0,
    };
    // Both descriptors are new, exclusively owned PTY endpoints on success.
    assert_eq!(
      unsafe {
        libc::openpty(
          &mut master,
          &mut slave,
          std::ptr::null_mut(),
          std::ptr::null_mut(),
          std::ptr::addr_of_mut!(size),
        )
      },
      0,
      "create dashboard PTY: {}",
      std::io::Error::last_os_error()
    );
    let master = unsafe { fs::File::from_raw_fd(master) };
    let slave = unsafe { fs::File::from_raw_fd(slave) };
    let flags = unsafe { libc::fcntl(master.as_raw_fd(), libc::F_GETFL) };
    assert!(flags >= 0, "read PTY descriptor flags");
    assert_eq!(
      unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK) },
      0,
      "make dashboard PTY nonblocking"
    );
    let original = Self::mode(&slave);
    assert_ne!(original.c_lflag & libc::ICANON, 0, "PTY starts canonical");
    assert_ne!(original.c_lflag & libc::ECHO, 0, "PTY starts with echo");
    assert_ne!(original.c_lflag & libc::ISIG, 0, "PTY starts with signals");
    assert_ne!(
      original.c_lflag & libc::IEXTEN,
      0,
      "PTY starts with extensions"
    );
    let child = fixture
      .api(&["dashboard"])
      .stdin(Stdio::from(slave.try_clone().expect("PTY input")))
      .stdout(Stdio::from(slave.try_clone().expect("PTY output")))
      .stderr(Stdio::from(slave.try_clone().expect("PTY diagnostics")))
      .spawn()
      .expect("start dashboard on actual terminal");
    let mut terminal = Self {
      child,
      master,
      slave,
      original,
      output: Vec::new(),
    };
    terminal.expect_text("\x1b[?1049h\x1b[?25l");
    let raw = Self::mode(&terminal.slave);
    assert_eq!(raw.c_lflag & (libc::ICANON | libc::ECHO | libc::IEXTEN), 0);
    assert_eq!(
      raw.c_lflag & libc::ISIG,
      terminal.original.c_lflag & libc::ISIG,
      "dashboard retains terminal signals"
    );
    assert_eq!(raw.c_iflag & (libc::IXON | libc::ICRNL), 0);
    assert_eq!(raw.c_cc[libc::VMIN], 1);
    assert_eq!(raw.c_cc[libc::VTIME], 0);
    terminal
  }

  fn mode(slave: &fs::File) -> libc::termios {
    let mut mode = unsafe { std::mem::zeroed() };
    assert_eq!(
      unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut mode) },
      0,
      "read actual PTY terminal mode"
    );
    mode
  }

  fn drain(&mut self) {
    let mut bytes = [0; 16384];
    loop {
      match self.master.read(&mut bytes) {
        Ok(0) => return,
        Ok(length) => self.output.extend_from_slice(&bytes[..length]),
        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return,
        Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
        Err(error) => panic!("read dashboard PTY: {error}"),
      }
    }
  }

  fn poll(&mut self, deadline: Instant) {
    let remaining = deadline.saturating_duration_since(Instant::now());
    assert!(
      !remaining.is_zero(),
      "dashboard did not reach expected state: {}",
      String::from_utf8_lossy(&self.output)
    );
    let mut descriptor = libc::pollfd {
      fd: self.master.as_raw_fd(),
      events: libc::POLLIN,
      revents: 0,
    };
    let milliseconds = remaining.as_millis().clamp(1, 20) as libc::c_int;
    let result = unsafe { libc::poll(&mut descriptor, 1, milliseconds) };
    assert!(
      result >= 0 || std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted,
      "poll dashboard PTY"
    );
    self.drain();
  }

  fn expect_output(&mut self, ready: impl Fn(&str) -> bool) {
    let deadline = Instant::now() + LIMIT;
    while !ready(&String::from_utf8_lossy(&self.output)) {
      assert!(
        self.child.try_wait().expect("dashboard status").is_none(),
        "dashboard exited before expected output: {}",
        String::from_utf8_lossy(&self.output)
      );
      self.poll(deadline);
    }
  }

  fn expect_text(&mut self, expected: &str) {
    self.expect_output(|output| output.contains(expected));
  }

  fn expect_layout(&mut self, columns: usize, rows: usize, session_column: usize) {
    use unicode_width::UnicodeWidthStr;

    self.expect_output(|output| {
      for frame in output.split("\x1b[H").skip(1) {
        let Some((frame, _)) = frame.split_once("\x1b[J") else {
          continue;
        };
        let visible = dashboard_visible_text(frame);
        let has_layout = visible.split('\n').any(|line| {
          line
            .find("Session:")
            .is_some_and(|offset| line[..offset].width() == session_column)
        });
        if has_layout {
          assert_eq!(
            visible.split('\n').count(),
            rows,
            "frame fits terminal height"
          );
          for line in visible.split('\n') {
            assert!(
              line.width() < columns,
              "frame leaves final terminal column unused: {line:?}"
            );
          }
          assert!(visible.contains("q quit"), "quit action remains visible");
          return true;
        }
      }
      false
    });
  }

  fn send(&mut self, keys: &[u8]) {
    self.drain();
    self.output.clear();
    self.master.write_all(keys).expect("dashboard key input");
  }

  fn resize(&mut self, columns: u16, rows: u16) {
    self.drain();
    self.output.clear();
    let size = libc::winsize {
      ws_row: rows,
      ws_col: columns,
      ws_xpixel: 0,
      ws_ypixel: 0,
    };
    assert_eq!(
      unsafe { libc::ioctl(self.slave.as_raw_fd(), libc::TIOCSWINSZ, &size) },
      0,
      "resize dashboard terminal"
    );
    assert!(porthmeus::signal::signal_pid(
      self.child.id(),
      libc::SIGWINCH
    ));
  }

  fn finished(&mut self) {
    let deadline = Instant::now() + LIMIT;
    let status = loop {
      if let Some(status) = self.child.try_wait().expect("wait for dashboard") {
        break status;
      }
      self.poll(deadline);
    };
    self.drain();
    assert!(
      status.success(),
      "dashboard exit: {status}; {}",
      String::from_utf8_lossy(&self.output)
    );
    assert!(
      String::from_utf8_lossy(&self.output).contains("\x1b[?25h\x1b[?1049l"),
      "dashboard restores cursor and leaves alternate screen"
    );
    let restored = Self::mode(&self.slave);
    assert_eq!(
      restored.c_iflag, self.original.c_iflag,
      "input flags restored"
    );
    assert_eq!(
      restored.c_oflag, self.original.c_oflag,
      "output flags restored"
    );
    assert_eq!(
      restored.c_cflag, self.original.c_cflag,
      "control flags restored"
    );
    // XNU sets PENDIN when TCSANOW re-enables ICANON, even with no queued input.
    // This is kernel reinput state, not an application mode flag left unrestored.
    // No further input or slave reads consume it before this fixture's snapshot.
    // https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/tty.c#L1359-L1392
    #[cfg(target_os = "macos")]
    let expected_local = self.original.c_lflag | libc::PENDIN;
    #[cfg(not(target_os = "macos"))]
    let expected_local = self.original.c_lflag;
    assert_eq!(restored.c_lflag, expected_local, "local flags restored");
    assert_eq!(
      restored.c_cc, self.original.c_cc,
      "control characters restored"
    );
    assert_eq!(
      unsafe { libc::cfgetispeed(&restored) },
      unsafe { libc::cfgetispeed(&self.original) },
      "input speed restored"
    );
    assert_eq!(
      unsafe { libc::cfgetospeed(&restored) },
      unsafe { libc::cfgetospeed(&self.original) },
      "output speed restored"
    );
  }

  fn quit(&mut self) {
    self.send(b"q");
    self.finished();
  }
}

impl Drop for DashboardPty {
  fn drop(&mut self) {
    let _ = self.child.kill();
    let _ = self.child.wait();
  }
}

fn dashboard_session(fixture: &Fixture, runtime: &Fixture, owned: bool) -> ManagedSession {
  dashboard_session_record(fixture, runtime, owned).0
}

fn dashboard_session_record(
  fixture: &Fixture,
  runtime: &Fixture,
  owned: bool,
) -> (ManagedSession, serde_json::Value) {
  let mut command = fixture.detached(owned);
  command.env("XDG_RUNTIME_DIR", &runtime.directory);
  let started = json_output(command, 0);
  let managed = ManagedSession::remember(runtime, &started["session"]);
  assert_eq!(started["reused"], false, "each fixture starts a new owner");
  assert!(
    started["session"]["primary_route"]["url"].is_string(),
    "dashboard precondition: session has a committed route"
  );
  if owned {
    for name in ["leader.pid", "descendant.pid"] {
      assert!(
        running(read_pid(&fixture.directory.join(name))),
        "dashboard precondition: owned command tree is live"
      );
    }
  }
  (managed, started)
}

fn dashboard_ids(runtime: &Fixture) -> Vec<String> {
  let document = json_output(runtime.api(&["list", "--json"]), 0);
  let mut ids: Vec<_> = document["sessions"]
    .as_array()
    .expect("authenticated session list")
    .iter()
    .map(|session| {
      session["session_id"]
        .as_str()
        .expect("session identity")
        .to_owned()
    })
    .collect();
  ids.sort();
  ids
}

#[test]
fn dashboard_one_confirmation_stops_frozen_sessions_not_new_or_external_servers() {
  let runtime = Fixture::new();
  let owned: [Fixture; 3] = std::array::from_fn(|_| Fixture::new());
  let attachment = Fixture::new();
  let mut sessions: Vec<_> = owned
    .iter()
    .map(|fixture| dashboard_session(fixture, &runtime, true))
    .collect();
  sessions.push(dashboard_session(&attachment, &runtime, false));
  let mut selected: Vec<_> = sessions.iter().map(|session| session.id.clone()).collect();
  selected.sort();
  assert_eq!(dashboard_ids(&runtime), selected);
  let mut terminal = DashboardPty::start(&runtime, 160, 36);
  terminal.expect_text("4 managed | 0 marked");
  terminal.send(b"a");
  terminal.expect_text("4 managed | 4 marked");
  terminal.send(b"x");
  terminal.expect_text("Review 4 managed sessions");
  terminal.expect_text("Stop 3 servers; unpublish 1 attachments.");
  for session in &sessions {
    terminal.expect_text(&session.id);
  }
  let late_fixture = Fixture::new();
  let late = dashboard_session(&late_fixture, &runtime, true);
  assert!(!selected.contains(&late.id));
  assert_eq!(dashboard_ids(&runtime).len(), 5);
  terminal.send(b"y");
  terminal.expect_text("Completed: 4 succeeded; 0 failed.");
  for fixture in &owned {
    assert_dashboard_stopped(fixture, true);
    assert!(
      running(fixture.backend.child.id()),
      "external target survives"
    );
  }
  assert_dashboard_stopped(&attachment, false);
  assert!(
    running(attachment.backend.child.id()),
    "unpublished target survives"
  );
  assert!(TcpStream::connect(("127.0.0.1", attachment.port)).is_ok());
  assert!(
    running(runtime.backend.child.id()),
    "unrelated listener survives"
  );
  assert!(TcpStream::connect(("127.0.0.1", runtime.port)).is_ok());
  assert_eq!(
    dashboard_ids(&runtime).as_slice(),
    std::slice::from_ref(&late.id)
  );
  assert!(late_fixture.directory.join("route.ready").exists());
  assert!(running(read_pid(
    &late_fixture.directory.join("leader.pid")
  )));
  terminal.send(b"yq");
  terminal.finished();
  assert_eq!(
    dashboard_ids(&runtime).as_slice(),
    std::slice::from_ref(&late.id),
    "idle y never stops"
  );
}

#[test]
fn dashboard_cancel_and_idle_confirmation_have_no_stop_effects() {
  let runtime = Fixture::new();
  let owned = Fixture::new();
  let attachment = Fixture::new();
  let command = dashboard_session(&owned, &runtime, true);
  let target = dashboard_session(&attachment, &runtime, false);
  let before = dashboard_ids(&runtime);
  let mut terminal = DashboardPty::start(&runtime, 120, 28);
  terminal.expect_text("2 managed | 0 marked");
  terminal.send(b"a");
  terminal.expect_text("2 managed | 2 marked");
  terminal.send(b"x");
  terminal.expect_text("Review 2 managed sessions");
  terminal.send(b"\x1b");
  terminal.expect_text("Cancelled. No stop requested.");
  terminal.send(b"yx");
  terminal.expect_text("Review 2 managed sessions");
  terminal.send(b"q");
  terminal.expect_text("Cancelled. No stop requested.");
  terminal.quit();
  assert_eq!(dashboard_ids(&runtime), before, "cancel keeps exact owners");
  assert!(before.contains(&command.id));
  assert!(before.contains(&target.id));
  assert!(owned.directory.join("route.ready").exists());
  assert!(attachment.directory.join("route.ready").exists());
  assert!(running(read_pid(&owned.directory.join("leader.pid"))));
  assert!(running(read_pid(&owned.directory.join("descendant.pid"))));
  assert!(running(attachment.backend.child.id()));
}

#[test]
fn dashboard_review_never_stops_a_restarted_session_generation() {
  let runtime = Fixture::new();
  let owned = Fixture::new();
  let attachment = Fixture::new();
  let old = dashboard_session(&owned, &runtime, true);
  let target = dashboard_session(&attachment, &runtime, false);
  let mut terminal = DashboardPty::start(&runtime, 160, 32);
  terminal.expect_text("2 managed | 0 marked");
  terminal.send(b"a");
  terminal.expect_text("2 managed | 2 marked");
  terminal.send(b"x");
  terminal.expect_text("Review 2 managed sessions");
  terminal.expect_text(&old.id);
  terminal.expect_text(&target.id);
  json_output(runtime.api(&["stop", &old.id, "--json"]), 0);
  assert_dashboard_stopped(&owned, true);
  let replacement = dashboard_session(&owned, &runtime, true);
  assert_ne!(
    old.id, replacement.id,
    "restart changes authenticated generation"
  );
  terminal.send(b"y");
  terminal.expect_text("Completed: 1 succeeded; 1 failed.");
  terminal.expect_text(&old.id);
  assert_dashboard_stopped(&attachment, false);
  assert_eq!(
    dashboard_ids(&runtime).as_slice(),
    std::slice::from_ref(&replacement.id)
  );
  assert!(running(read_pid(&owned.directory.join("leader.pid"))));
  assert!(owned.directory.join("route.ready").exists());
  assert!(running(attachment.backend.child.id()));
  terminal.quit();
  assert_eq!(
    dashboard_ids(&runtime).as_slice(),
    std::slice::from_ref(&replacement.id)
  );
}

#[test]
fn dashboard_narrow_resize_quit_and_signal_restore_the_real_terminal() {
  let runtime = Fixture::new();
  let fixture = Fixture::new();
  let session = dashboard_session(&fixture, &runtime, true);
  for signal in [None, Some(libc::SIGTERM)] {
    let mut terminal = DashboardPty::start(&runtime, 100, 24);
    terminal.expect_text("1 managed | 0 marked");
    terminal.expect_layout(100, 24, 47);
    terminal.resize(36, 12);
    terminal.expect_layout(36, 12, 0);
    if let Some(signal) = signal {
      assert!(porthmeus::signal::signal_pid(terminal.child.id(), signal));
      terminal.finished();
    } else {
      terminal.quit();
    }
    assert_eq!(
      dashboard_ids(&runtime).as_slice(),
      std::slice::from_ref(&session.id)
    );
    assert!(running(read_pid(&fixture.directory.join("leader.pid"))));
  }
}

#[test]
fn dashboard_without_a_terminal_reports_real_managed_sessions_without_stopping_them() {
  let runtime = Fixture::new();
  let owned = Fixture::new();
  let attachment = Fixture::new();
  let (command, command_start) = dashboard_session_record(&owned, &runtime, true);
  let (target, target_start) = dashboard_session_record(&attachment, &runtime, false);
  let before = dashboard_ids(&runtime);
  let mut dashboard = Process::start(runtime.api(&["dashboard"]));
  assert!(dashboard.wait().success());
  let output = dashboard.finished_output();
  assert!(
    !output.contains('\x1b'),
    "non-TTY output has no terminal escapes"
  );
  assert!(output.contains("Managed sessions"), "{output}");
  for (managed, started, effect) in [
    (&command, &command_start, "stop server"),
    (&target, &target_start, "unpublish attachment"),
  ] {
    let session = &started["session"];
    let url = session["primary_route"]["url"]
      .as_str()
      .expect("exact startup URL");
    let directory = session["cwd"].as_str().expect("canonical startup project");
    let argv: Vec<_> = session["command"]
      .as_array()
      .expect("startup command argv")
      .iter()
      .map(|argument| argument.as_str().expect("command argument"))
      .collect();
    let expected = format!("{} | {effect} | {url} | {directory} | {argv:?}", managed.id);
    assert!(
      output.lines().any(|line| line == expected),
      "exact managed identity, effect, URL, project and argv: {expected:?}; {output}"
    );
  }
  assert_eq!(
    dashboard_ids(&runtime),
    before,
    "printing a table has no stop effects"
  );
  assert!(owned.directory.join("route.ready").exists());
  assert!(attachment.directory.join("route.ready").exists());
  assert!(running(read_pid(&owned.directory.join("leader.pid"))));
  assert!(running(attachment.backend.child.id()));
}

fn assert_dashboard_stopped(fixture: &Fixture, owned: bool) {
  assert!(
    fixture.directory.join("cleaned").exists(),
    "session's Serve process completed cleanup"
  );
  assert!(!fixture.directory.join("route.ready").exists());
  assert!(!fixture.directory.join("route.json").exists());
  assert!(!running(read_pid(&fixture.directory.join("serve.pid"))));
  if owned {
    for name in ["leader.pid", "descendant.pid"] {
      assert!(
        !running(read_pid(&fixture.directory.join(name))),
        "selected owned command tree stopped"
      );
    }
  }
}

fn dashboard_visible_text(frame: &str) -> String {
  let mut visible = String::new();
  let mut characters = frame.chars();
  while let Some(character) = characters.next() {
    match character {
      '\x1b' => {
        assert_eq!(characters.next(), Some('['), "renderer emits CSI escapes");
        for control in characters.by_ref() {
          if ('@'..='~').contains(&control) {
            break;
          }
        }
      }
      '\r' => {}
      character => visible.push(character),
    }
  }
  visible
}

impl Fixture {
  fn delegated(
    &self,
    mut command: Command,
    mode: &str,
  ) -> (Command, std::os::unix::net::UnixListener) {
    let launcher = self.directory.join("private-publisher");
    let executable = std::env::current_exe().expect("publisher fixture executable");
    let executable = executable
      .to_str()
      .expect("fixture path")
      .replace('\'', "'\\''");
    let script = format!(
      "#!{}\n[ \"$#\" -eq 0 ] || exit 91\nexec 3>&1\n\
       exec '{executable}' --exact delegated_publisher_fixture --nocapture 1>&2\n",
      fixture_shell().display()
    );
    fs::write(&launcher, script).expect("private publisher launcher");
    fs::set_permissions(&launcher, fs::Permissions::from_mode(0o700))
      .expect("executable private publisher");
    let gate = self.directory.join("publisher-gate.sock");
    let listener = std::os::unix::net::UnixListener::bind(&gate).expect("publisher gate");
    listener
      .set_nonblocking(true)
      .expect("bounded publisher acceptance");
    command
      .env("PORTHMEUS_PUBLISHER", launcher)
      .env("PORTHMEUS_PUBLISHER_FIXTURE", &self.directory)
      .env("PORTHMEUS_PUBLISHER_MODE", mode)
      .env("PORTHMEUS_PUBLISHER_GATE", gate);
    (command, listener)
  }

  fn delegated_app(&self) -> Command {
    let mut command = self.api(&[]);
    command
      .arg("--tailscale-cli")
      .arg(self.directory.join("tailscale"))
      .args(["--idle-timeout", "0"])
      .arg(std::env::current_exe().expect("app fixture executable"))
      .args(["--exact", "delegated_app_fixture", "--nocapture"])
      .env("PORTHMEUS_DELEGATED_APP", &self.directory);
    command
  }

  fn delegated_request(&self) -> serde_json::Value {
    serde_json::from_slice(
      &fs::read(self.directory.join("publisher.request")).expect("publisher request"),
    )
    .expect("publisher request JSON")
  }

  fn assert_delegated_clean(&self, owned: bool) {
    wait_until(|| self.directory.join("publisher.closed").exists());
    wait_until(|| !running(read_pid(&self.directory.join("publisher.pid"))));
    self.assert_clean(owned);
    assert!(
      !self.directory.join("serve.pid").exists(),
      "delegated publication never falls back to CLI Serve"
    );
    for route in self.delegated_request()["routes"]
      .as_array()
      .expect("routes")
    {
      let port = route["bridge_port"].as_u64().expect("bridge port") as u16;
      wait_until(|| TcpStream::connect(("127.0.0.1", port)).is_err());
    }
    assert!(
      running(self.backend.child.id()),
      "external backend is never owned"
    );
    let mut backend = TcpStream::connect(("127.0.0.1", self.port)).expect("external listener");
    backend
      .write_all(b"GET / HTTP/1.0\r\n\r\n")
      .expect("external request");
    let mut response = String::new();
    backend
      .read_to_string(&mut response)
      .expect("external response");
    assert!(response.ends_with("\r\n\r\nok"), "{response}");
  }
}

struct PublisherFixtureLease(PathBuf);

impl Drop for PublisherFixtureLease {
  fn drop(&mut self) {
    for name in ["route.ready", "route.json"] {
      let _ = fs::remove_file(self.0.join(name));
    }
    let _ = fs::write(self.0.join("publisher.closed"), b"lease ended");
  }
}

#[test]
fn delegated_publisher_fixture() {
  use std::os::fd::FromRawFd;

  let Some(directory) = std::env::var_os("PORTHMEUS_PUBLISHER_FIXTURE") else {
    return;
  };
  let directory = PathBuf::from(directory);
  let _lease = PublisherFixtureLease(directory.clone());
  fs::write(
    directory.join("publisher.pid"),
    std::process::id().to_string(),
  )
  .expect("publisher identity");
  let mut input = BufReader::new(std::io::stdin());
  let mut frame = String::new();
  input
    .read_line(&mut frame)
    .expect("first stdin request frame");
  assert!(
    frame.len() <= 65536 && frame.ends_with('\n'),
    "bounded complete frame"
  );
  let request: serde_json::Value = serde_json::from_str(&frame).expect("request JSON");
  let object = request.as_object().expect("request object");
  assert_eq!(
    object.keys().map(String::as_str).collect::<Vec<_>>(),
    ["dns_name", "routes", "timeout_ms", "version"]
  );
  assert_eq!(request["version"], 1);
  assert_eq!(request["dns_name"], "fixture.ts.net");
  assert!((1..=30000).contains(&request["timeout_ms"].as_u64().expect("bounded budget")));
  let routes = request["routes"].as_array().expect("route batch");
  assert!((1..=64).contains(&routes.len()));
  let mut web = serde_json::Map::new();
  for route in routes {
    assert_eq!(
      route
        .as_object()
        .expect("route object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>(),
      ["bridge_port", "https_port"]
    );
    let https = route["https_port"].as_u64().expect("numeric HTTPS port");
    let bridge = route["bridge_port"].as_u64().expect("numeric bridge port");
    assert!((1..=65535).contains(&https) && ![443, 8443, 10000].contains(&https));
    assert!((1..=65535).contains(&bridge));
    assert!(
      web
        .insert(
          format!("fixture.ts.net:{https}"),
          serde_json::json!({"Handlers": {"/": {"Proxy": format!("http://127.0.0.1:{bridge}")}}})
        )
        .is_none(),
      "unique HTTPS route"
    );
  }
  fs::write(directory.join("publisher.request"), &frame).expect("captured request");
  let mut gate = std::os::unix::net::UnixStream::connect(
    std::env::var_os("PORTHMEUS_PUBLISHER_GATE").expect("publisher gate path"),
  )
  .expect("publisher test gate");
  gate
    .write_all(b"r")
    .expect("request accepted acknowledgment");
  // The launcher gives protocol stdout its own descriptor so libtest diagnostics cannot
  // accidentally become a successful publisher response.
  let mut output = unsafe { fs::File::from_raw_fd(3) };
  match std::env::var("PORTHMEUS_PUBLISHER_MODE")
    .expect("publisher behavior")
    .as_str()
  {
    mode @ ("ready" | "cleanup_failed") => {
      assert_eq!(read_gate_byte(&mut gate), b'a');
      let config = serde_json::json!({"Foreground": {"fixture": {"Web": web}}});
      fs::write(
        directory.join("route.json"),
        serde_json::to_vec(&config).expect("config JSON"),
      )
      .expect("leased route state");
      fs::write(directory.join("route.ready"), b"committed").expect("commit route");
      output
        .write_all(b"{\"status\":\"ready\"}\n")
        .expect("publisher ready");
      output.flush().expect("flush ready");
      let mut polls = [
        libc::pollfd {
          fd: input.get_ref().as_raw_fd(),
          events: libc::POLLIN,
          revents: 0,
        },
        libc::pollfd {
          fd: gate.as_raw_fd(),
          events: libc::POLLIN,
          revents: 0,
        },
      ];
      assert!(unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as _, -1) } > 0);
      if polls[1].revents != 0 {
        assert_eq!(read_gate_byte(&mut gate), b'x', "simulated publisher crash");
      } else {
        assert_eq!(
          input.read(&mut [0]).expect("read lifetime lease"),
          0,
          "stdin EOF"
        );
        fs::write(directory.join("publisher.eof"), b"closed").expect("lease EOF evidence");
        if mode == "cleanup_failed" {
          eprintln!("publisher-cleanup-failed: release rejected");
          drop(_lease);
          std::process::exit(23);
        }
      }
    }
    "denied" => {
      eprintln!("publisher-denied: administrator has not granted this account publication");
    }
    "failed" => {
      output
        .write_all(b"{\"status\":\"failed\",\"message\":\"protected-route-denial\"}\n")
        .expect("typed publication failure");
    }
    "timed_out" => {
      output
        .write_all(b"{\"status\":\"timed_out\"}\n")
        .expect("typed timeout");
    }
    "malformed" => {
      output
        .write_all(b"{\"status\":\"ready\",\"unexpected\":true}\n")
        .expect("invalid response");
    }
    "oversized" => {
      let _ = output.write_all(&vec![b'x'; 70000]);
      let _ = output.write_all(b"\n");
    }
    "crash" => {
      drop(_lease);
      std::process::exit(19);
    }
    "blocked" => {
      assert_eq!(input.read(&mut [0]).expect("blocked helper lease"), 0);
    }
    "drip" => {
      let mut poll = libc::pollfd {
        fd: input.get_ref().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
      };
      loop {
        let count = unsafe { libc::poll(&mut poll, 1, 20) };
        assert!(count >= 0, "poll dripping helper lease");
        if count > 0 {
          assert_eq!(input.read(&mut [0]).expect("dripping helper lease"), 0);
          break;
        }
        if output.write_all(b" ").is_err() {
          break;
        }
      }
    }
    mode => panic!("unknown publisher fixture behavior: {mode}"),
  }
}

#[test]
fn delegated_app_fixture() {
  let Some(directory) = std::env::var_os("PORTHMEUS_DELEGATED_APP") else {
    return;
  };
  let directory = PathBuf::from(directory);
  let primary = TcpListener::bind("127.0.0.1:0").expect("owned primary");
  let helper = TcpListener::bind("127.0.0.1:0").expect("owned helper");
  let state = serde_json::json!({
    "primary": primary.local_addr().expect("primary address").port(),
    "helper": helper.local_addr().expect("helper address").port(),
    "uid": unsafe { libc::geteuid() },
    "pid": std::process::id(),
    "cwd": std::env::current_dir().expect("app cwd"),
    "argv": std::env::args().collect::<Vec<_>>(),
  });
  fs::write(
    directory.join("app.json"),
    serde_json::to_vec(&state).expect("app state JSON"),
  )
  .expect("app identity");
  for (listener, status) in [(primary, "200 OK"), (helper, "401 Unauthorized")] {
    std::thread::spawn(move || {
      for incoming in listener.incoming() {
        let mut stream = incoming.expect("owned request");
        let mut byte = [0];
        let mut headers = Vec::new();
        while stream.read_exact(&mut byte).is_ok() {
          headers.push(byte[0]);
          if headers.ends_with(b"\r\n\r\n") {
            break;
          }
        }
        let _ = write!(stream, "HTTP/1.0 {status}\r\nContent-Length: 2\r\n\r\nok");
      }
    });
  }
  if let Some(path) = std::env::var_os("PORTHMEUS_CHILD_GATE") {
    let mut gate = std::os::unix::net::UnixStream::connect(path).expect("app exit gate");
    gate.write_all(b"r").expect("app ready acknowledgment");
    let code = read_gate_byte(&mut gate);
    eprintln!("child-exit-{code}");
    std::process::exit(i32::from(code));
  }
  loop {
    std::thread::park();
  }
}

#[test]
fn delegated_primary_and_helpers_are_unpublished_until_ack_and_keep_user_identity() {
  let fixture = Fixture::new();
  let unrelated = TcpListener::bind("127.0.0.1:0").expect("unrelated listener");
  let command = fixture.delegated_app();
  let expected: Vec<_> = command
    .get_args()
    .map(|arg| arg.to_string_lossy().into_owned())
    .collect();
  let (command, gate) = fixture.delegated(command, "ready");
  let mut foreground = Process::start(command);
  let mut publisher = accept_child(&gate);
  let listed = json_output(fixture.api(&["list", "--json"]), 0);
  let pending = &listed["sessions"][0];
  assert!(pending["primary_route"].is_null());
  assert_eq!(pending["helper_routes"], serde_json::json!([]));
  assert!(!foreground.output().contains("Porthmeus URL:"));
  assert!(!fixture.directory.join("route.ready").exists());
  let managed = ManagedSession::remember(&fixture, pending);
  let app: serde_json::Value =
    serde_json::from_slice(&fs::read(fixture.directory.join("app.json")).expect("app identity"))
      .expect("app JSON");
  assert_eq!(
    app["uid"],
    unsafe { libc::geteuid() },
    "dev command keeps caller account"
  );
  assert_eq!(
    app["cwd"],
    serde_json::json!(fixture.directory.canonicalize().expect("cwd"))
  );
  let first = expected
    .iter()
    .position(|arg| arg == app["argv"][0].as_str().expect("argv0"))
    .expect("declared executable");
  assert_eq!(app["argv"], serde_json::json!(&expected[first..]));
  assert_eq!(pending["command"], app["argv"]);
  publisher
    .write_all(b"a")
    .expect("grant publication acknowledgment");
  let url = foreground.ready();
  let listed = json_output(fixture.api(&["list", "--json"]), 0);
  let session = &listed["sessions"][0];
  assert_eq!(session["primary_route"]["url"], url);
  assert_eq!(session["primary_route"]["local_port"], app["primary"]);
  assert_eq!(session["helper_routes"][0]["local_port"], app["helper"]);
  assert_eq!(
    session["helper_routes"].as_array().expect("helpers").len(),
    1
  );
  let request = fixture.delegated_request();
  let routes = request["routes"].as_array().expect("route batch");
  assert_eq!(routes.len(), 2, "one atomic primary/helper publication");
  for (route, local) in routes
    .iter()
    .zip([&session["primary_route"], &session["helper_routes"][0]])
  {
    let https = route["https_port"].as_u64().expect("HTTPS port");
    assert_eq!(local["url"], format!("https://fixture.ts.net:{https}/"));
    let bridge = route["bridge_port"].as_u64().expect("bridge port") as u16;
    let mut stream = TcpStream::connect(("127.0.0.1", bridge)).expect("published bridge");
    write!(
      stream,
      "GET / HTTP/1.0\r\nHost: fixture.ts.net:{https}\r\n\r\n"
    )
    .expect("bridge HTTP request");
    let mut response = String::new();
    stream
      .read_to_string(&mut response)
      .expect("bridge response");
    assert!(response.ends_with("\r\n\r\nok"), "{response}");
  }
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  assert_eq!(foreground.wait().code(), Some(128 + libc::SIGTERM));
  fixture.assert_delegated_clean(false);
  wait_until(|| !running(app["pid"].as_u64().expect("owned PID") as u32));
  assert!(
    fixture.directory.join("publisher.eof").exists(),
    "stop closes stdio lease"
  );
  assert!(TcpStream::connect(unrelated.local_addr().expect("unrelated address")).is_ok());
}

#[test]
fn delegated_detached_start_inherits_launcher_and_reuses_exact_session() {
  let fixture = Fixture::new();
  let (command, gate) = fixture.delegated(fixture.detached(true), "ready");
  let mut launcher = Process::start(command);
  let mut publisher = accept_child(&gate);
  publisher.write_all(b"a").expect("publisher ready");
  let started = launcher.json(0);
  let managed = ManagedSession::remember(&fixture, &started["session"]);
  assert_eq!(started["schema_version"], 1);
  assert_eq!(started["reused"], false);
  assert_eq!(
    started["session"]["primary_route"]["local_port"],
    fixture.port
  );
  assert_eq!(started["session"]["helper_routes"], serde_json::json!([]));
  let mut duplicate = fixture.detached(true);
  duplicate.env(
    "PORTHMEUS_PUBLISHER",
    fixture.directory.join("private-publisher"),
  );
  let reused = json_output(duplicate, 0);
  assert_eq!(reused["reused"], true);
  assert_eq!(reused["session"]["session_id"], managed.id);
  assert_eq!(
    fs::read_to_string(fixture.directory.join("launches")).expect("one launch"),
    "launch\n"
  );
  json_output(fixture.api(&["stop", &managed.id, "--json"]), 0);
  fixture.assert_delegated_clean(true);
  assert!(fixture.directory.join("publisher.eof").exists());
}

#[test]
fn delegated_rejected_or_broken_helpers_never_fallback_or_leave_owned_children() {
  for (mode, diagnostic) in [
    ("denied", Some("publisher-denied")),
    ("failed", Some("protected-route-denial")),
    ("malformed", None),
    ("oversized", None),
    ("crash", None),
  ] {
    let fixture = Fixture::new();
    let foreground = fixture.command("0", true);
    let mut command = fixture.api(&["start", "--json", "--timeout", "2s"]);
    command.args(foreground.get_args());
    let (command, gate) = fixture.delegated(command, mode);
    let mut launcher = Process::start(command);
    let _publisher = accept_child(&gate);
    let failed = launcher.json(1);
    assert_eq!(
      failed["error"]["code"], "startup_failed",
      "{mode}: {failed}"
    );
    assert!(failed.get("session").is_none(), "{mode}: {failed}");
    if let Some(diagnostic) = diagnostic {
      assert!(
        failed["error"]["logs"]
          .as_str()
          .expect("captured launcher diagnostics")
          .contains(diagnostic),
        "{mode}: {failed}"
      );
    }
    fixture.assert_delegated_clean(true);
    assert_eq!(
      json_output(fixture.api(&["list", "--json"]), 0)["sessions"],
      serde_json::json!([])
    );
  }
}

#[test]
fn delegated_helper_deadlines_are_absolute_even_when_output_drips() {
  for mode in ["blocked", "drip", "timed_out"] {
    let fixture = Fixture::new();
    let foreground = fixture.command("0", true);
    let mut command = fixture.api(&["start", "--json", "--timeout", "0.5s"]);
    command.args(foreground.get_args());
    let (command, gate) = fixture.delegated(command, mode);
    let started = Instant::now();
    let mut launcher = Process::start(command);
    let _publisher = accept_child(&gate);
    let failed = launcher.json(4);
    assert_eq!(
      failed["error"]["code"], "startup_timeout",
      "{mode}: {failed}"
    );
    assert!(failed.get("session").is_none(), "{mode}: {failed}");
    assert!(
      started.elapsed() < LIMIT,
      "{mode}: helper exceeded existing fixture bound"
    );
    fixture.assert_delegated_clean(true);
  }
}

#[test]
fn delegated_idle_and_hard_kill_release_only_owned_processes_and_routes() {
  for (owned, hard_kill) in [(false, false), (false, true), (true, false), (true, true)] {
    let fixture = Fixture::new();
    let unrelated = TcpListener::bind("127.0.0.1:0").expect("unrelated listener");
    let (command, gate) = fixture.delegated(
      fixture.command(if hard_kill { "0" } else { "0.4s" }, owned),
      "ready",
    );
    let mut process = Process::start(command);
    let mut publisher = accept_child(&gate);
    publisher.write_all(b"a").expect("publisher ready");
    process.ready();
    if hard_kill {
      process
        .child
        .kill()
        .expect("hard kill delegated supervisor");
    }
    let status = process.wait();
    if !hard_kill {
      assert!(status.success());
    }
    fixture.prune_registry();
    fixture.assert_delegated_clean(owned);
    assert!(
      fixture.directory.join("publisher.eof").exists(),
      "lease ends even after SIGKILL"
    );
    assert!(TcpStream::connect(unrelated.local_addr().expect("unrelated address")).is_ok());
  }
}

#[test]
fn delegated_ready_helper_exit_stops_owned_command_without_republication() {
  let fixture = Fixture::new();
  let (command, gate) = fixture.delegated(fixture.command("0", true), "ready");
  let mut process = Process::start(command);
  let mut publisher = accept_child(&gate);
  publisher.write_all(b"a").expect("publisher ready");
  process.ready();
  publisher
    .write_all(b"x")
    .expect("terminate acknowledged helper");
  assert_eq!(process.wait().code(), Some(1));
  fixture.assert_delegated_clean(true);
  assert!(process
    .finished_output()
    .contains("Tailscale ended the Serve session"));
}

#[test]
fn delegated_child_exit_four_is_not_reclassified_as_helper_timeout() {
  let fixture = Fixture::new();
  let mut command = fixture.api(&["start", "--json", "--timeout", "0.5s", "--tailscale-cli"]);
  command
    .arg(fixture.directory.join("tailscale"))
    .args(["--target", &format!("http://127.0.0.1:{}", fixture.port)]);
  let child_gate = fixture.child_gate(&mut command);
  let (command, publisher_gate) = fixture.delegated(command, "blocked");
  let mut launcher = Process::start(command);
  let mut child = accept_child(&child_gate);
  let _publisher = accept_child(&publisher_gate);
  child
    .write_all(&[4])
    .expect("release original child failure");
  let failed = launcher.json(1);
  assert_eq!(failed["error"]["code"], "startup_failed");
  assert!(failed["error"]["logs"]
    .as_str()
    .expect("child logs")
    .contains("child-exit-4"));
  fixture.assert_delegated_clean(false);
}

#[test]
fn delegated_signal_during_startup_keeps_signal_provenance_and_closes_lease() {
  let fixture = Fixture::new();
  let (command, gate) = fixture.delegated(fixture.command("0", true), "blocked");
  let mut process = Process::start(command);
  let _publisher = accept_child(&gate);
  assert_eq!(
    unsafe { libc::kill(process.child.id() as libc::pid_t, libc::SIGINT) },
    0
  );
  assert_eq!(process.wait().code(), Some(128 + libc::SIGINT));
  fixture.assert_delegated_clean(true);
  assert!(!process.finished_output().contains("Porthmeus URL:"));
}

#[test]
fn actual_publisher_version_is_safe_and_nonroot_operation_refuses_before_input() {
  use std::os::unix::process::CommandExt;

  let fixture = Fixture::new();
  let binary = publisher_bin();
  let version = Command::new(&binary)
    .arg("--version")
    .output()
    .expect("publisher version");
  assert!(version.status.success());
  assert_eq!(
    String::from_utf8(version.stdout).expect("version UTF-8"),
    format!("{}\n", env!("CARGO_PKG_VERSION"))
  );
  let mut command = Command::new(&binary);
  command.current_dir(&fixture.directory);
  let entries = || {
    let mut names: Vec<_> = fs::read_dir(&fixture.directory)
      .expect("fixture directory")
      .map(|entry| entry.expect("directory entry").file_name())
      .collect();
    names.sort();
    names
  };
  if unsafe { libc::geteuid() } == 0 {
    let executable = fixture.directory.join("nonroot-publisher");
    fs::copy(&binary, &executable).expect("nonroot-accessible publisher executable");
    fs::set_permissions(&fixture.directory, fs::Permissions::from_mode(0o755))
      .expect("nonroot fixture traversal");
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o755))
      .expect("nonroot executable permissions");
    command = Command::new(executable);
    command
      .current_dir(&fixture.directory)
      .uid(65534)
      .gid(65534);
  }
  let before = entries();
  let output = command
    .stdin(Stdio::null())
    .output()
    .expect("nonroot publisher entry");
  assert_eq!(output.status.code(), Some(1));
  assert!(
    output.stdout.is_empty(),
    "nonroot operation cannot report publication"
  );
  assert!(
    String::from_utf8_lossy(&output.stderr).contains("root"),
    "{output:?}"
  );
  assert_eq!(entries(), before, "nonroot operation creates no user state");
}

#[test]
fn delegated_helper_cleanup_failure_turns_successful_child_exit_into_operational_failure() {
  let fixture = Fixture::new();
  let mut command = fixture.command("0", false);
  let child_gate = fixture.child_gate(&mut command);
  let (command, publisher_gate) = fixture.delegated(command, "cleanup_failed");
  let mut process = Process::start(command);
  let mut child = accept_child(&child_gate);
  let mut publisher = accept_child(&publisher_gate);
  publisher
    .write_all(b"a")
    .expect("publisher readiness acknowledgment");
  process.ready();
  child
    .write_all(&[0])
    .expect("successful development command exit");
  assert_eq!(process.wait().code(), Some(1));
  fixture.assert_delegated_clean(false);
  assert!(
    fixture.directory.join("publisher.eof").exists(),
    "helper fails only after the parent releases its lease"
  );
  let output = process.finished_output();
  assert!(output.contains("publisher cleanup failed"), "{output}");
  assert!(
    output.contains("publisher-cleanup-failed: release rejected"),
    "{output}"
  );
}
