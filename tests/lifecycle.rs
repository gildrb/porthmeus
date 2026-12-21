//! Real process supervision against a fake Tailscale CLI, never a live tailnet.
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::time::{Duration, Instant};

static NEXT: AtomicU64 = AtomicU64::new(0);
const LIMIT: Duration = Duration::from_secs(8);
const FAKE: &str = r#"#!/bin/sh
set -eu
if [ "$1" = status ]; then
  printf '%s\n' '{"BackendState":"Running","Self":{"DNSName":"fixture.ts.net.","CapMap":{"https":null}}}'
  exit
fi
if [ "$1" = serve ] && [ "${2:-}" = status ]; then
  if [ -f "$FAKE_STATE/route.json" ]; then cat "$FAKE_STATE/route.json"; else printf 'null\n'; fi
  exit
fi
if [ "$1" = serve ]; then
  port=${3#--https=}
  printf '%s\n' "$$" > "$FAKE_STATE/serve.pid"
  trap 'rm -f "$FAKE_STATE/route.json"; printf stopped > "$FAKE_STATE/cleaned"; exit 0' INT TERM HUP
  if [ "${FAKE_HOLD_SERVE:-0}" != 1 ]; then
    sleep "${FAKE_START_DELAY:-0}"
    printf '{"Foreground":{"fixture":{"Web":{"fixture.ts.net:%s":{"Handlers":{"/":{"Proxy":"%s"}}}}}}}' "$port" "$4" > "$FAKE_STATE/route.tmp"
    mv "$FAKE_STATE/route.tmp" "$FAKE_STATE/route.json"
  fi
  while :; do sleep 0.05; done
fi
exit 1
"#;

struct Process {
    child: Child,
    lines: Receiver<String>,
}

impl Process {
    fn start(mut command: Command) -> Self {
        let mut child = command
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("start fixture process");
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
        let directory = std::env::temp_dir().join(format!(
            "porthmeus-lifecycle-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&directory).expect("isolated fixture directory");
        fs::write(directory.join("tailscale"), FAKE).expect("fake CLI");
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

    fn command(&self, idle: &str, owned: bool) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_porthmeus"));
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
            command.args(["sh", "-c", "echo launch >> launches; echo $$ > leader.pid; sleep 60 & echo $! > descendant.pid; wait"]);
        }
        command
    }

    fn bridge(&self) -> String {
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
        let output = Command::new(env!("CARGO_BIN_EXE_porthmeus"))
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
        wait_until(|| self.directory.join("cleaned").exists());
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
        assert!(
            !self.directory.join("route.json").exists(),
            "only the owned route is removed"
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
        let serve = read_pid(&self.directory.join("serve.pid"));
        wait_until(|| !running(serve));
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

fn read_pid(path: &Path) -> u32 {
    fs::read_to_string(path)
        .expect("pid file")
        .trim()
        .parse()
        .expect("pid number")
}

fn running(pid: u32) -> bool {
    if unsafe { libc::kill(pid as libc::pid_t, 0) } != 0 {
        return false;
    }
    #[cfg(target_os = "linux")]
    if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat")) {
        return stat
            .rsplit_once(')')
            .is_some_and(|(_, fields)| !fields.trim_start().starts_with('Z'));
    }
    true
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
    for incoming in listener.incoming() {
        let mut stream = incoming.expect("backend connection");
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
                if stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").is_err() { return; }
                while stream.write_all(&[0x89, 0]).is_ok() {
                    std::thread::sleep(Duration::from_millis(20));
                }
            } else {
                let _ = stream.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nok");
            }
        });
    }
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
    write!(socket, "GET / HTTP/1.1\r\nHost: {authority}\r\nOrigin: https://{authority}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n").expect("upgrade request");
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
        command.args(["sh", "-c", &format!("sleep 0.4; exit {code}")]);
        let mut process = Process::start(command);
        process.ready();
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
    let command = "sh -c echo launch >> launches; echo $$ > leader.pid; sleep 60 & echo $! > descendant.pid; wait";
    let mut owner_command = Command::new("sleep");
    owner_command.arg("60").current_dir(&fixture.directory);
    let owner = Process::start(owner_command);
    let url = format!("https://fixture.ts.net:{}/", fixture.port);
    fs::write(registry.join(format!("routes-{}.json", owner.child.id())), serde_json::to_vec(&serde_json::json!({"pid": owner.child.id(), "command": command, "routes": [{"local_port": fixture.port, "url": url}]})).expect("legacy record JSON")).expect("legacy record");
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
    wait_until(|| {
        process
            .output()
            .contains("Tailscale Serve startup timed out")
    });
    fixture.assert_clean(false);
}
