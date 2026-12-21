use crate::cli::{parse_config, Config, ParseOutcome, TargetUrl};
use crate::discovery;
use crate::guardian::GuardedChild as ChildProcess;
use crate::localapi::PublishedRoute;
use crate::localapi::Session;
use crate::proxy::{Activity, Bridge};
use crate::serve::{serve_command, RESERVED_FUNNEL_PORTS};
use crate::session::{Acquisition, SessionLock};
use crate::signal::Events;
use crate::tailscale::{self, ServeConfig, Tailscale};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::RawFd;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Startup-only cadence for listener discovery and CLI readiness checks.
/// Once the URL is printed, Porthmeus sleeps until a signal, child exit, or
/// connection arrives.
const POLL_INTERVAL: Duration = Duration::from_millis(150);
const MAX_SERVE_ATTEMPTS: usize = 4;

/// Foreground `tailscale serve` CLI, used only without a LocalAPI socket.
/// Its output goes to an unlinked temporary file, read only after it exits:
/// no capture threads and no buffered copy while it runs.
struct ServeProcess {
    process: ChildProcess,
    output: File,
}

impl ServeProcess {
    fn start(cli: &Path, https_port: u16, bridge: &str, lock: RawFd) -> Result<Self, String> {
        let output = unlinked_temp_file()?;
        let stdout = output
            .try_clone()
            .map_err(|error| format!("start Tailscale Serve: {error}"))?;
        let stderr = output
            .try_clone()
            .map_err(|error| format!("start Tailscale Serve: {error}"))?;
        let command = serve_command(cli, https_port, bridge);
        let (mut builder, control) = ChildProcess::command(&command, Some(lock), libc::SIGINT)?;
        builder.stdin(Stdio::null()).stdout(stdout).stderr(stderr);
        let process = ChildProcess::start(builder, control)
            .map_err(|error| format!("start Tailscale Serve: {error}"))?;
        Ok(Self { process, output })
    }

    fn read_output(&mut self) -> String {
        let mut bytes = Vec::new();
        let read = self
            .output
            .rewind()
            .and_then(|()| self.output.read_to_end(&mut bytes));
        match read {
            Ok(_) => String::from_utf8_lossy(&bytes).into_owned(),
            Err(error) => format!("(could not read Tailscale Serve output: {error})\n"),
        }
    }

    /// None while running; Some(output) once the CLI exited.
    fn poll_exit(&mut self) -> Option<String> {
        match self.process.process.try_wait() {
            Ok(Some(_)) | Err(_) => Some(self.read_output()),
            Ok(None) => None,
        }
    }

    /// SIGINT lets tailscale remove its own foreground session; the kill is
    /// only the fallback for a wedged CLI.
    fn stop(&mut self) -> String {
        self.process.stop(libc::SIGINT);
        self.read_output()
    }
}

/// A private file with no name: created exclusively (0600), then unlinked.
fn unlinked_temp_file() -> Result<File, String> {
    let directory = std::env::temp_dir();
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.subsec_nanos());
    for attempt in 0..16u32 {
        let path = directory.join(format!(
            "porthmeus-serve-{}-{stamp}-{attempt}",
            std::process::id()
        ));
        match std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(file) => {
                std::fs::remove_file(&path).map_err(|error| {
                    format!("remove temporary file {}: {error}", path.display())
                })?;
                return Ok(file);
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("create temporary file: {error}")),
        }
    }
    Err("create temporary file: no unused name".to_string())
}

/// The CLI fallback's lifecycle: start, retry on config races, poll Serve
/// status until the route appears.
struct CliRoute {
    cli: PathBuf,
    https_port: u16,
    bridge_url: String,
    process: Option<ServeProcess>,
    attempts: usize,
    retry_at: Option<Instant>,
}

/// Who keeps the Serve route alive.
enum Route {
    /// tailscaled holds it for as long as this LocalAPI connection is open.
    Local(Session),
    Cli(CliRoute),
}

impl Route {
    fn fd(&self) -> RawFd {
        match self {
            Self::Local(session) => session.fd(),
            Self::Cli(_) => -1,
        }
    }

    /// Drains a Local session's notifications; a CLI route has none.
    fn drain(&mut self) -> bool {
        match self {
            Self::Local(session) => session.drain(),
            Self::Cli(_) => true,
        }
    }
}

impl Route {
    /// Ends the route. The CLI's output is shown only if it never became
    /// ready: normal route announcements stay hidden.
    fn stop(self, stderr: &mut dyn Write, ready: bool) {
        match self {
            // Closing the connection makes tailscaled delete the route.
            Self::Local(session) => drop(session),
            Self::Cli(mut route) => {
                if let Some(mut process) = route.process.take() {
                    let output = process.stop();
                    if !ready {
                        let _ = write!(stderr, "{output}");
                    }
                }
            }
        }
    }
}

/// Why supervision ended; cleanup depends on it.
enum Exit {
    Signal(i32),
    ChildExited(i32),
    Idle,
    Failed(Failure),
}

pub fn run(args: Vec<String>) -> i32 {
    if args.first().map(String::as_str) == Some(crate::guardian::INTERNAL) {
        return crate::guardian::run(&args[1..]);
    }
    let mut stderr = std::io::stderr();
    match parse_config(&args) {
        Ok(ParseOutcome::Help) => {
            print!("{}", crate::cli::usage_text());
            0
        }
        Ok(ParseOutcome::Version(version)) => {
            println!("{version}");
            0
        }
        Ok(ParseOutcome::Config(config)) => run_config(config),
        Ok(ParseOutcome::Urls(port)) => urls(port),
        Ok(ParseOutcome::Dashboard) => crate::dashboard::run(),
        Err(error) => {
            let _ = writeln!(stderr, "porthmeus: {error}");
            2
        }
    }
}

struct Failure {
    code: i32,
    message: Option<String>,
}

impl Failure {
    fn error(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: Some(message.into()),
        }
    }

    fn plain(code: i32) -> Self {
        Self {
            code,
            message: None,
        }
    }
}

fn run_config(c: Config) -> i32 {
    let mut stdout = std::io::stdout();
    let mut stderr = std::io::stderr();
    let session = match SessionLock::acquire(&c) {
        Ok(Acquisition::Owned(session)) => session,
        Ok(Acquisition::Reuse(routes)) => {
            for route in routes {
                let _ = writeln!(stdout, "Porthmeus URL: {}", route.url);
            }
            let _ = writeln!(stderr, "porthmeus: reusing the existing session; publication options and idle timeout belong to its original invocation");
            return 0;
        }
        Err(error) => {
            let _ = writeln!(stderr, "porthmeus: {error}");
            return 1;
        }
    };
    let events = match Events::install(&[]) {
        Ok(events) => events,
        Err(error) => {
            let _ = writeln!(stderr, "porthmeus: {error}");
            return 1;
        }
    };

    let outcome = supervise(&c, &events, &mut stdout, &session);
    match outcome {
        Ok(()) => 0,
        Err(failure) => {
            if let Some(message) = failure.message {
                if crate::signal::last_signal() == 0 {
                    let _ = writeln!(stderr, "porthmeus: {message}");
                }
            }
            failure.code
        }
    }
}

fn supervise(
    c: &Config,
    events: &Events,
    stdout: &mut dyn Write,
    session: &SessionLock,
) -> Result<(), Failure> {
    let tailscale = Tailscale::connect(c.tailscale_cli.as_deref()).map_err(Failure::error)?;
    let node = tailscale.node().map_err(Failure::error)?;
    let initial = tailscale.serve_config().map_err(Failure::error)?;
    if c.port != 0 {
        if RESERVED_FUNNEL_PORTS.contains(&c.port) {
            return Err(Failure::error(
                "choose a dedicated HTTPS port, excluding Funnel ports 443, 8443, and 10000",
            ));
        }
        if initial.uses_port(c.port) {
            return Err(Failure::error(format!(
                "HTTPS port {} is already configured in Tailscale Serve; choose another with --https",
                c.port
            )));
        }
    }
    if c.target.is_none() && !c.command.is_empty() {
        if let Some(tool) = discovery::required_tools_missing() {
            return Err(Failure::error(format!(
                "automatic discovery requires {tool}"
            )));
        }
    }

    // Spawn the dev command in its own process group.
    let mut child_state: Option<ChildProcess> = None;
    if !c.command.is_empty() {
        child_state = Some(spawn_child(&c.command, session.fd()).map_err(Failure::error)?);
    }
    let run = Run {
        events,
        tailscale: &tailscale,
        dns_name: &node.dns_name,
        requested_port: c.port,
        config: &initial,
        deadline: Instant::now() + c.timeout,
        ignore: &c.ignore,
        command: c.command.join(" "),
        session,
        activity: Arc::new(Activity::default()),
        idle_timeout: c.idle_timeout,
    };
    let terminal = child_state.as_ref().is_some_and(|child| child.terminal);
    let (exit, route) = run.execute(stdout, c.target.clone(), &mut child_state);
    // A duplicate must not reuse URLs whose cleanup has begun.
    let _ = session.publish(&[]);
    // Stop the dev command first, then remove its route, as before.
    let failure = match exit {
        Exit::Signal(signal_number) => {
            terminate_child(&mut child_state, signal_number);
            Failure::plain(128 + signal_number)
        }
        Exit::ChildExited(code) => {
            terminate_child(&mut child_state, libc::SIGTERM);
            Failure::plain(code)
        }
        Exit::Idle => {
            terminate_child(&mut child_state, libc::SIGTERM);
            let _ = writeln!(std::io::stderr(), "porthmeus: idle timeout reached (no authorized HTTP requests); stopped this session");
            Failure::plain(0)
        }
        Exit::Failed(failure) => {
            terminate_child(&mut child_state, libc::SIGTERM);
            failure
        }
    };
    if terminal {
        hand_terminal(unsafe { libc::getpgrp() });
    }
    if let Some((route, ready)) = route {
        route.stop(&mut std::io::stderr(), ready);
        crate::registry::remove();
    }
    if failure.code == 0 {
        Ok(())
    } else {
        Err(failure)
    }
}

/// One run's fixed parameters.
struct Run<'a> {
    events: &'a Events,
    tailscale: &'a Tailscale,
    /// The node's MagicDNS name: the host of every published authority.
    dns_name: &'a str,
    /// The HTTPS port `--https` asked for, or 0 to publish each port under its
    /// own local number when Tailscale Serve has it free.
    requested_port: u16,
    /// The Serve config before this run, for choosing free HTTPS ports.
    config: &'a ServeConfig,
    deadline: Instant,
    ignore: &'a [u16],
    /// The dev command, recorded with the routes so a reader can tell two
    /// sessions apart.
    command: String,
    session: &'a SessionLock,
    activity: Arc<Activity>,
    idle_timeout: Duration,
}

impl Run<'_> {
    /// Resolves the target, publishes its routes, and supervises until
    /// something ends the run. Returns the route (and whether it became
    /// ready) so the caller removes it after stopping the dev command.
    fn execute(
        &self,
        stdout: &mut dyn Write,
        target: Option<TargetUrl>,
        child_state: &mut Option<ChildProcess>,
    ) -> (Exit, Option<(Route, bool)>) {
        let target = match target {
            Some(target) => target,
            None => match self.discover(child_state) {
                Ok(target) => target,
                Err(exit) => return (exit, None),
            },
        };
        let published = match self.plan_routes(&target, child_state) {
            Ok(published) => published,
            Err(exit) => return (exit, None),
        };
        let routes: Vec<PublishedRoute> =
            published.iter().map(|(route, _)| route.clone()).collect();
        let route = match self.tailscale {
            Tailscale::Local(api) => api.open_route(&routes).map(Route::Local),
            Tailscale::Cli(cli) => match routes.first() {
                Some(primary) => ServeProcess::start(
                    cli,
                    primary.https_port,
                    &primary.bridge_url,
                    self.session.fd(),
                )
                .map(|process| {
                    Route::Cli(CliRoute {
                        cli: cli.clone(),
                        https_port: primary.https_port,
                        bridge_url: primary.bridge_url.clone(),
                        process: Some(process),
                        attempts: 1,
                        retry_at: None,
                    })
                }),
                None => return (failed("no route to publish"), None),
            },
        };
        let mut route = match route {
            Ok(route) => route,
            Err(error) => return (failed(error), None),
        };
        if let Route::Local(session) = &route {
            for dropped in session.dropped_routes().unwrap_or_default() {
                let _ = writeln!(
                    std::io::stderr(),
                    "porthmeus: left out the Serve route only root may set ({dropped}); the service that owns it must restore it"
                );
            }
        }
        let mut ready = false;
        if matches!(route, Route::Local(_)) {
            self.activity.start();
            let recorded: Vec<crate::registry::Route> = published
                .iter()
                .map(|(published, target)| crate::registry::Route {
                    local_port: target.port,
                    url: format!("https://{}/", published.authority),
                })
                .collect();
            if let Err(error) = self.session.publish(&recorded) {
                return (failed(error), Some((route, ready)));
            }
            if let Err(error) = crate::registry::write(&self.command, &recorded) {
                let _ = writeln!(std::io::stderr(), "porthmeus: {error}");
            }
            for (published, target) in &published {
                if let Err(failure) = announce(stdout, &published.authority, target) {
                    return (Exit::Failed(failure), Some((route, ready)));
                }
            }
            ready = true;
        }
        let exit = self.supervise(stdout, &mut route, &target, child_state, &mut ready);
        (exit, Some((route, ready)))
    }

    /// One bridge and one HTTPS port per exposed loopback port: the app's
    /// first, then every other listener the dev server holds, each under its
    /// own port number when Tailscale Serve has it free.
    fn plan_routes(
        &self,
        target: &TargetUrl,
        child_state: &Option<ChildProcess>,
    ) -> Result<Vec<(PublishedRoute, TargetUrl)>, Exit> {
        let mut targets = vec![target.clone()];
        if let Some(child) = child_state {
            targets.extend(discovery::other_targets(child.pid, target.port));
        }
        let mut taken = BTreeSet::new();
        let mut published = Vec::new();
        for (index, target) in targets.into_iter().enumerate() {
            let https_port = if index == 0 && self.requested_port != 0 {
                self.requested_port
            } else {
                published_port(target.port, self.config, &taken).map_err(failed)?
            };
            taken.insert(https_port);
            let authority = authority(self.dns_name, https_port);
            let (bridge, bridge_port) =
                Bridge::bind(&target, authority.clone(), Arc::clone(&self.activity))
                    .map_err(failed)?;
            bridge.start().map_err(failed)?;
            published.push((
                PublishedRoute {
                    https_port,
                    authority,
                    bridge_url: format!("http://127.0.0.1:{bridge_port}"),
                },
                target,
            ));
        }
        Ok(published)
    }

    /// Polls the child's processes for its loopback listener.
    fn discover(&self, child_state: &mut Option<ChildProcess>) -> Result<TargetUrl, Exit> {
        let Some(root_pid) = child_state.as_ref().map(|child| child.pid) else {
            return Err(failed("provide a command or --target"));
        };
        loop {
            if let Some(signal_number) = self.events.take_signal() {
                return Err(Exit::Signal(signal_number));
            }
            if let Some(code) = child_exit_code(child_state) {
                return Err(Exit::ChildExited(code));
            }
            let unready = match discovery::discover_target(root_pid, self.ignore) {
                Ok(discovery::Discovery::Found(target)) => return Ok(target),
                Ok(discovery::Discovery::Pending(probes)) => probes,
                Err(error) => return Err(failed(error)),
            };
            if Instant::now() >= self.deadline {
                return match unready.as_slice() {
                    // A server that answers `/` with neither 2xx nor 3xx, such
                    // as an API: chosen once nothing better came by the deadline.
                    [sole] => discovery::target(sole).map_err(failed),
                    [] => Err(failed(
                        "no loopback HTTP listener found before timeout; bind to localhost or select --target",
                    )),
                    _ => Err(failed(format!(
                        "multiple child HTTP listeners found but none answered GET / with 2xx or 3xx before timeout: {}; select one with --target, or leave a helper server out with --ignore",
                        discovery::describe(&unready)
                    ))),
                };
            }
            self.events.wait(Some(
                POLL_INTERVAL.min(self.deadline.saturating_duration_since(Instant::now())),
            ));
        }
    }

    /// Sleeps in poll(2) on the signal pipe and the LocalAPI session: every
    /// wakeup is real work. Bridge workers accept connections on their own.
    fn supervise(
        &self,
        stdout: &mut dyn Write,
        route: &mut Route,
        target: &TargetUrl,
        child_state: &mut Option<ChildProcess>,
        ready: &mut bool,
    ) -> Exit {
        let mut route_readable = false;
        loop {
            if let Some(signal_number) = self.events.take_signal() {
                return Exit::Signal(signal_number);
            }
            if let Some(code) = child_exit_code(child_state) {
                return Exit::ChildExited(code);
            }
            if self
                .activity
                .remaining(self.idle_timeout)
                .is_some_and(|remaining| remaining.is_zero())
            {
                return Exit::Idle;
            }
            if route_readable && !route.drain() {
                return failed(
                    "Tailscale ended the Serve session: tailscaled restarted or its Serve config was replaced",
                );
            }
            let timeout = match route {
                Route::Local(_) => None,
                Route::Cli(cli) => match cli.step(stdout, self, target, ready) {
                    Ok(timeout) => timeout,
                    Err(exit) => return exit,
                },
            };
            let timeout = min_timeout(timeout, self.activity.remaining(self.idle_timeout));
            let [route_ready, _] = self.events.wait_with(&[route.fd()], timeout);
            route_readable = route_ready;
        }
    }
}

impl CliRoute {
    /// Advances the CLI's lifecycle; returns how long to sleep at most.
    fn step(
        &mut self,
        stdout: &mut dyn Write,
        run: &Run<'_>,
        target: &TargetUrl,
        ready: &mut bool,
    ) -> Result<Option<Duration>, Exit> {
        let now = Instant::now();
        if self.retry_at.is_some_and(|when| now >= when) {
            self.retry_at = None;
            self.process = Some(
                ServeProcess::start(
                    &self.cli,
                    self.https_port,
                    &self.bridge_url,
                    run.session.fd(),
                )
                .map_err(failed)?,
            );
            self.attempts += 1;
        }
        if let Some(output) = self.process.as_mut().and_then(ServeProcess::poll_exit) {
            self.process = None;
            let recoverable =
                !*ready && self.attempts < MAX_SERVE_ATTEMPTS && output.contains("etag mismatch");
            if recoverable {
                let delay = Duration::from_millis(100 * self.attempts as u64);
                self.retry_at = Some(now + delay);
                return Ok(Some(delay));
            }
            if *ready {
                return Err(Exit::Failed(Failure::plain(1)));
            }
            eprint!("{output}");
            return Err(failed(
                "Tailscale Serve stopped; check HTTPS setup, permissions, and port conflicts",
            ));
        }
        if let Some(when) = self.retry_at {
            return Ok(Some(when.saturating_duration_since(now)));
        }
        if *ready {
            return Ok(None);
        }
        if now >= run.deadline {
            return Err(failed(
                "Tailscale Serve startup timed out; check HTTPS setup and permissions",
            ));
        }
        let authority = authority(run.dns_name, self.https_port);
        let status = tailscale::read_serve_config(&self.cli).map_err(failed)?;
        if status.owns_route(&authority, &self.bridge_url) {
            run.activity.start();
            let recorded = [crate::registry::Route {
                local_port: target.port,
                url: format!("https://{authority}/"),
            }];
            run.session.publish(&recorded).map_err(failed)?;
            if let Err(error) = crate::registry::write(&run.command, &recorded) {
                let _ = writeln!(std::io::stderr(), "porthmeus: {error}");
            }
            announce(stdout, &authority, target).map_err(Exit::Failed)?;
            *ready = true;
            return Ok(None);
        }
        Ok(Some(POLL_INTERVAL))
    }
}

fn min_timeout(left: Option<Duration>, right: Option<Duration>) -> Option<Duration> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(timeout), None) | (None, Some(timeout)) => Some(timeout),
        (None, None) => None,
    }
}

fn failed(message: impl Into<String>) -> Exit {
    Exit::Failed(Failure::error(message))
}

/// The authority a published route answers on.
fn authority(dns_name: &str, https_port: u16) -> String {
    format!("{dns_name}:{https_port}")
}

fn announce(stdout: &mut dyn Write, authority: &str, target: &TargetUrl) -> Result<(), Failure> {
    writeln!(
        stdout,
        "Porthmeus URL: https://{authority}/\nLocal target: {}",
        target.url()
    )
    .and_then(|()| stdout.flush())
    .map_err(|error| Failure::error(error.to_string()))
}

/// The HTTPS port for a local port: the same number when Tailscale Serve and
/// the Funnel reservations leave it free, otherwise the next free one above.
fn published_port(
    local_port: u16,
    config: &ServeConfig,
    taken: &BTreeSet<u16>,
) -> Result<u16, String> {
    let mut port = local_port;
    loop {
        if !RESERVED_FUNNEL_PORTS.contains(&port)
            && !taken.contains(&port)
            && !config.uses_port(port)
        {
            return Ok(port);
        }
        port = port
            .checked_add(1)
            .ok_or_else(|| "no free HTTPS port left above the local port".to_string())?;
    }
}

/// Prints the HTTPS URLs Porthmeus published, so an agent or a script reuses
/// the URL of a dev server that is already open instead of starting a second
/// Porthmeus for it.
fn urls(port: Option<u16>) -> i32 {
    let mut found = false;
    for route in crate::registry::live_routes() {
        if port.is_some_and(|wanted| wanted != route.local_port) {
            continue;
        }
        println!("{}", route.url);
        found = true;
    }
    i32::from(!found)
}

fn child_exit_code(child_state: &mut Option<ChildProcess>) -> Option<i32> {
    let child = child_state.as_mut()?;
    match child.process.try_wait() {
        Ok(Some(status)) => Some(status.code().unwrap_or(1)),
        Ok(None) => None,
        Err(_) => Some(1),
    }
}

fn spawn_child(command: &[String], lock: RawFd) -> Result<ChildProcess, String> {
    let Some(program) = command.first() else {
        return Err("empty command".to_string());
    };
    let mut command_builder = Command::new(program);
    command_builder.args(&command[1..]);
    let (mut builder, control) =
        ChildProcess::command(&command_builder, Some(lock), libc::SIGTERM)?;
    builder
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());
    ChildProcess::start(builder, control)
}

/// Makes `group` the terminal's foreground process group. SIGTTOU is blocked
/// meanwhile, since a background caller would otherwise be stopped by it.
/// Async-signal-safe: the child runs it between fork and exec.
pub(crate) fn hand_terminal(group: libc::pid_t) {
    unsafe {
        let mut block: libc::sigset_t = std::mem::zeroed();
        let mut previous: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut block);
        libc::sigaddset(&mut block, libc::SIGTTOU);
        libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut previous);
        let _ = libc::tcsetpgrp(libc::STDIN_FILENO, group);
        libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
    }
}

fn terminate_child(child_state: &mut Option<ChildProcess>, signal_number: i32) {
    if let Some(mut child) = child_state.take() {
        child.stop(signal_number);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(json: &str) -> ServeConfig {
        tailscale::parse_serve_config(json).expect("valid serve config")
    }

    #[test]
    fn publishes_a_local_port_under_its_own_number() {
        let empty = config("null");
        assert_eq!(published_port(5173, &empty, &BTreeSet::new()), Ok(5173));
    }

    #[test]
    fn steps_past_ports_serve_already_uses() {
        let used = config(r#"{"TCP": {"4774": {"HTTPS": true}}}"#);
        assert_eq!(published_port(4774, &used, &BTreeSet::new()), Ok(4775));
    }

    #[test]
    fn steps_past_ports_this_run_already_took() {
        let empty = config("null");
        let mut taken = BTreeSet::new();
        taken.insert(5173);
        assert_eq!(published_port(5173, &empty, &taken), Ok(5174));
    }

    #[test]
    fn steps_past_the_funnel_reservations() {
        let empty = config("null");
        assert_eq!(published_port(8443, &empty, &BTreeSet::new()), Ok(8444));
    }
}
