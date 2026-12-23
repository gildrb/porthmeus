use crate::cli::{parse_config, Config, ParseOutcome, TargetUrl};
use crate::discovery;
use crate::guardian::GuardedChild as ChildProcess;
use crate::localapi::{LocalApi, PublishError, PublishedRoute, Session};
use crate::proxy::{Activity, Bridge};
use crate::publisher;
use crate::serve::{serve_command, RESERVED_FUNNEL_PORTS};
use crate::session::{Acquisition, SessionLock};
use crate::signal::Events;
use crate::tailscale::{self, ServeConfig, Tailscale};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::fd::OwnedFd;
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
/// An adopted server is not our child, so no SIGCHLD wakes us when it exits.
const ADOPTED_POLL_INTERVAL: Duration = Duration::from_secs(1);
const MAX_SERVE_ATTEMPTS: usize = 4;

/// Foreground `tailscale serve` CLI, used only without a LocalAPI socket.
/// Its latest 64 KiB of stdout/stderr are drained into a private unlinked file;
/// the collector is finished before diagnostics are read.
struct ServeProcess {
  process: ChildProcess,
  output: File,
  capture: crate::control::TailCapture,
}

impl ServeProcess {
  fn start(cli: &Path, https_port: u16, bridge: &str, lock: RawFd) -> Result<Self, String> {
    let output = unlinked_temp_file()?;
    let (capture, writer) = crate::control::TailCapture::start(&output)?;
    let stdout = OwnedFd::from(
      writer
        .try_clone()
        .map_err(|error| format!("start Tailscale Serve capture: {error}"))?,
    );
    let stderr = OwnedFd::from(writer);
    let command = serve_command(cli, https_port, bridge);
    let (mut builder, control) = ChildProcess::command(&command, Some(lock), libc::SIGINT)?;
    builder
      .stdin(Stdio::null())
      .stdout(Stdio::from(stdout))
      .stderr(Stdio::from(stderr));
    let process = ChildProcess::start(builder, control)
      .map_err(|error| format!("start Tailscale Serve: {error}"))?;
    Ok(Self {
      process,
      output,
      capture,
    })
  }

  fn read_output(&mut self) -> String {
    let capture_error = self.capture.finish().err();
    let mut bytes = Vec::new();
    let read = self
      .output
      .rewind()
      .and_then(|()| self.output.read_to_end(&mut bytes));
    let mut output = match read {
      Ok(_) => String::from_utf8_lossy(&bytes).into_owned(),
      Err(error) => format!("(could not read Tailscale Serve output: {error})\n"),
    };
    if let Some(error) = capture_error {
      output.push_str(&format!("\n(Tailscale Serve capture: {error})\n"));
    }
    output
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
        std::fs::remove_file(&path)
          .map_err(|error| format!("remove temporary file {}: {error}", path.display()))?;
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

/// Publication authority is selected once; read transport never grants a fallback.
enum Publication<'a> {
  Local(&'a LocalApi),
  Delegated(&'a Path),
  Cli(&'a Path),
}

impl<'a> Publication<'a> {
  fn select(program: Option<&'a Path>, tailscale: &'a Tailscale) -> Self {
    match (program, tailscale) {
      (Some(program), _) => Self::Delegated(program),
      (None, Tailscale::Local(api)) => Self::Local(api),
      (None, Tailscale::Cli(cli)) => Self::Cli(cli),
    }
  }
}

/// Who keeps the Serve route alive.
enum Route {
  /// tailscaled holds it for as long as this LocalAPI connection is open.
  Local(Session),
  Delegated(publisher::Session),
  Cli(CliRoute),
}

impl Route {
  fn fd(&self) -> RawFd {
    match self {
      Self::Local(session) => session.fd(),
      Self::Delegated(session) => session.fd(),
      Self::Cli(_) => -1,
    }
  }

  /// Drains the confirmed session's liveness channel; a CLI route has none.
  fn drain(&mut self) -> bool {
    match self {
      Self::Local(session) => session.drain(),
      Self::Delegated(session) => session.drain(),
      Self::Cli(_) => true,
    }
  }
}

impl Route {
  /// Ends the route. The CLI's output is shown only if it never became
  /// ready: normal route announcements stay hidden.
  fn stop(self, stderr: &mut dyn Write, ready: bool) -> Result<(), PublishError> {
    match self {
      // Closing the connection makes tailscaled delete the route.
      Self::Local(session) => {
        drop(session);
        Ok(())
      }
      Self::Delegated(session) => session.stop(stderr, ready),
      Self::Cli(mut route) => {
        if let Some(mut process) = route.process.take() {
          let output = process.stop();
          if !ready {
            let _ = write!(stderr, "{output}");
          }
        }
        Ok(())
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

impl Exit {
  fn outcome(&self) -> RunOutcome {
    match self {
      Self::Signal(signal) => RunOutcome::Exited(128 + signal),
      Self::ChildExited(code) => RunOutcome::Exited(*code),
      Self::Idle => RunOutcome::Exited(0),
      Self::Failed(failure) => failure.outcome(),
    }
  }
}

/// Private supervisor provenance; child exit codes never stand in for timeouts.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub(crate) enum RunOutcome {
  Exited(i32),
  TimedOut,
}

impl RunOutcome {
  pub(crate) fn code(self) -> i32 {
    match self {
      Self::Exited(code) => code,
      Self::TimedOut => 1,
    }
  }
}

pub fn run(args: Vec<String>) -> i32 {
  run_with_outcome(args).code()
}

pub(crate) fn run_with_outcome(args: Vec<String>) -> RunOutcome {
  if args.first().map(String::as_str) == Some(crate::guardian::INTERNAL) {
    return RunOutcome::Exited(crate::guardian::run(&args[1..]));
  }
  let mut stderr = std::io::stderr();
  match parse_config(&args) {
    Ok(ParseOutcome::Help) => {
      print!("{}", crate::cli::usage_text());
      RunOutcome::Exited(0)
    }
    Ok(ParseOutcome::Version(version)) => {
      println!("{version}");
      RunOutcome::Exited(0)
    }
    Ok(ParseOutcome::Config(config)) => run_config(config),
    Ok(ParseOutcome::Urls(port)) => RunOutcome::Exited(urls(port)),
    Ok(ParseOutcome::Dashboard) => RunOutcome::Exited(crate::dashboard::run()),
    Err(error) => {
      let _ = writeln!(stderr, "porthmeus: {error}");
      RunOutcome::Exited(2)
    }
  }
}

enum Failure {
  Error(String),
  Plain(i32),
  TimedOut(String),
}

impl Failure {
  fn error(message: impl Into<String>) -> Self {
    Self::Error(message.into())
  }

  fn plain(code: i32) -> Self {
    Self::Plain(code)
  }

  fn outcome(&self) -> RunOutcome {
    match self {
      Self::Plain(code) => RunOutcome::Exited(*code),
      Self::Error(_) => RunOutcome::Exited(1),
      Self::TimedOut(_) => RunOutcome::TimedOut,
    }
  }

  fn report(self, stderr: &mut dyn Write) -> RunOutcome {
    let outcome = self.outcome();
    let message = match self {
      Self::Plain(_) => return outcome,
      Self::Error(message) | Self::TimedOut(message) => message,
    };
    if crate::signal::last_signal() == 0 {
      let _ = writeln!(stderr, "porthmeus: {message}");
    }
    outcome
  }
}

fn run_config(c: Config) -> RunOutcome {
  let mut stdout = std::io::stdout();
  let mut stderr = std::io::stderr();
  let session = match SessionLock::acquire(&c) {
    Ok(Acquisition::Owned(session)) => session,
    Ok(Acquisition::Reuse(routes)) => {
      for route in routes {
        let _ = writeln!(stdout, "Porthmeus URL: {}", route.url);
      }
      let _ = writeln!(
        stderr,
        "porthmeus: reusing the existing session; publication options and idle timeout \
         belong to its original invocation"
      );
      return RunOutcome::Exited(0);
    }
    Err(error) => {
      let _ = writeln!(stderr, "porthmeus: {error}");
      return RunOutcome::Exited(1);
    }
  };
  let events = match Events::install(&[]) {
    Ok(events) => events,
    Err(error) => {
      let _ = writeln!(stderr, "porthmeus: {error}");
      return RunOutcome::Exited(1);
    }
  };

  let outcome = supervise(&c, &events, &mut stdout, &session);
  match outcome {
    Ok(()) => RunOutcome::Exited(0),
    Err(failure) => failure.report(&mut stderr),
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

  // Spawn the dev command in its own process group, unless the same command
  // is already running in this project outside Porthmeus.
  let mut existing: Option<u32> = None;
  let mut child_state: Option<ChildProcess> = None;
  if !c.command.is_empty() {
    if c.target.is_none() {
      existing = discovery::existing_server(&c.command, session.cwd()).map_err(Failure::error)?;
      if let Some(pid) = existing {
        let _ = writeln!(
          std::io::stderr(),
          "porthmeus: reusing already-running `{}` (pid {pid}); Porthmeus will not stop it",
          c.command.join(" ")
        );
      }
    }
    if existing.is_none() {
      child_state = Some(spawn_child(&c.command, session.fd()).map_err(Failure::error)?);
    }
  }
  let run = Run {
    events,
    publication: Publication::select(c.publisher.as_deref(), &tailscale),
    dns_name: &node.dns_name,
    requested_port: c.port,
    config: &initial,
    deadline: Instant::now() + c.timeout,
    phase_timeout: c.timeout,
    ignore: &c.ignore,
    command: c.command.join(" "),
    session,
    activity: Arc::new(Activity::default()),
    idle_timeout: c.idle_timeout,
    existing,
  };
  let terminal = child_state.as_ref().is_some_and(|child| child.terminal);
  let (exit, route) = run.execute(stdout, c.target.clone(), &mut child_state);
  // Publish terminal provenance before cleanup can outlive a launcher's
  // deadline: a child exit4 must never be guessed to mean a timeout.
  if let Err(error) = session.finish(exit.outcome()) {
    let _ = writeln!(std::io::stderr(), "porthmeus: {error}");
  }
  // A duplicate must not reuse URLs whose cleanup has begun.
  let _ = session.publish(&[]);
  // Stop the dev command first, then remove its route, as before.
  let mut failure = match exit {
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
      let _ = writeln!(
        std::io::stderr(),
        "porthmeus: idle timeout reached (no authorized HTTP requests); stopped this session"
      );
      Failure::plain(0)
    }
    Exit::Failed(failure) => {
      terminate_child(&mut child_state, libc::SIGTERM);
      failure
    }
  };
  if terminal {
    hand_terminal(crate::sys::process_group_id());
  }
  if let Some((route, ready)) = route {
    let cleanup = route.stop(&mut std::io::stderr(), ready);
    crate::registry::remove();
    if let Err(error) = cleanup {
      let message = format!("publisher cleanup failed: {error}");
      if matches!(failure, Failure::Plain(0)) {
        failure = Failure::error(message);
        if let Err(error) = session.finish(failure.outcome()) {
          let _ = writeln!(std::io::stderr(), "porthmeus: {error}");
        }
      } else {
        let _ = writeln!(std::io::stderr(), "porthmeus: {message}");
      }
    }
  }
  match failure {
    Failure::Plain(0) => Ok(()),
    failure => Err(failure),
  }
}

/// One run's fixed parameters.
struct Run<'a> {
  events: &'a Events,
  publication: Publication<'a>,
  /// The node's MagicDNS name: the host of every published authority.
  dns_name: &'a str,
  /// The HTTPS port `--https` asked for, or 0 to publish each port under its
  /// own local number when Tailscale Serve has it free.
  requested_port: u16,
  /// The Serve config before this run, for choosing free HTTPS ports.
  config: &'a ServeConfig,
  deadline: Instant,
  phase_timeout: Duration,
  ignore: &'a [u16],
  /// The dev command, recorded with the routes so a reader can tell two
  /// sessions apart.
  command: String,
  session: &'a SessionLock,
  activity: Arc<Activity>,
  idle_timeout: Duration,
  /// Root PID of an already-running command adopted instead of spawned.
  existing: Option<u32>,
}

impl Run<'_> {
  /// Resolves the target, publishes its routes, and supervises until
  /// something ends the run. Returns the route (and whether it became
  /// ready) so the caller removes it after stopping the dev command.
  fn execute(
    mut self,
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
    // Target selection ends discovery; publication gets its own bounded
    // phase, including a sole non-success HTTP candidate chosen at the edge.
    self.deadline = Instant::now() + self.phase_timeout;
    if let Err(exit) = self.check_startup() {
      return (exit, None);
    }
    let published = match self.plan_routes(&target, child_state) {
      Ok(published) => published,
      Err(exit) => return (exit, None),
    };
    let routes: Vec<PublishedRoute> = published.iter().map(|(route, _)| route.clone()).collect();
    let route = match self.publication {
      Publication::Delegated(program) => {
        publisher::start(program, &routes, self.deadline, self.events).map(Route::Delegated)
      }
      Publication::Local(api) => api
        .open_route_until(&routes, self.deadline, self.events)
        .map(Route::Local),
      Publication::Cli(cli) => match routes.first() {
        Some(primary) => ServeProcess::start(
          cli,
          primary.https_port,
          &primary.bridge_url,
          self.session.fd(),
        )
        .map(|process| {
          Route::Cli(CliRoute {
            cli: cli.to_path_buf(),
            https_port: primary.https_port,
            bridge_url: primary.bridge_url.clone(),
            process: Some(process),
            attempts: 1,
            retry_at: None,
          })
        })
        .map_err(PublishError::Failed),
        None => Err(PublishError::Failed("no route to publish".into())),
      },
    }
    .map_err(|error| match error {
      PublishError::TimedOut => timed_out("Tailscale Serve publication timed out before readiness"),
      PublishError::Interrupted(signal) => Exit::Signal(signal),
      PublishError::Failed(message) => failed(message),
    });
    // Publication IO can outlast the command. Keep its actual exit provenance,
    // rather than turning a child exit code into the publisher's timeout.
    if let Some(exit) = self
      .events
      .peek_signal()
      .map(Exit::Signal)
      .or_else(|| child_exit_code(child_state).map(Exit::ChildExited))
    {
      return (exit, route.ok().map(|route| (route, false)));
    }
    let mut route = match route {
      Ok(route) => route,
      Err(exit) => return (exit, None),
    };
    let mut ready = false;
    if let Err(exit) = self.check_startup() {
      return (exit, Some((route, ready)));
    }
    if matches!(route, Route::Local(_) | Route::Delegated(_)) {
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
        if let Err(exit) = self.announce(stdout, &published.authority, target) {
          return (exit, Some((route, ready)));
        }
      }
      ready = true;
    }
    let exit = self.supervise(stdout, &mut route, &target, child_state, &mut ready);
    (exit, Some((route, ready)))
  }

  fn check_startup(&self) -> Result<(), Exit> {
    if let Some(signal) = self.events.peek_signal() {
      return Err(Exit::Signal(signal));
    }
    if Instant::now() >= self.deadline {
      return Err(timed_out("server startup timed out before route readiness"));
    }
    Ok(())
  }

  fn announce(
    &self,
    stdout: &mut dyn Write,
    authority: &str,
    target: &TargetUrl,
  ) -> Result<(), Exit> {
    self.check_startup()?;
    writeln!(
      stdout,
      "Porthmeus URL: https://{authority}/\nLocal target: {}",
      target.url()
    )
    .and_then(|()| stdout.flush())
    .map_err(|error| failed(error.to_string()))
  }

  /// Plan only published routes: the primary, then owned helper listeners
  /// for confirmed publishers. CLI Serve publishes the primary alone.
  fn plan_routes(
    &self,
    target: &TargetUrl,
    child_state: &Option<ChildProcess>,
  ) -> Result<Vec<(PublishedRoute, TargetUrl)>, Exit> {
    let mut targets = vec![target.clone()];
    if !matches!(self.publication, Publication::Cli(_)) {
      if let Some(child) = child_state {
        targets.extend(discovery::other_targets(child.pid, target.port));
      } else if let Some(pid) = self.existing {
        targets.extend(discovery::other_existing_targets(pid, target.port));
      }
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
        Bridge::bind(&target, authority.clone(), Arc::clone(&self.activity)).map_err(failed)?;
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

  /// Polls the child's processes for its loopback listener, or the adopted
  /// external server's ppid descendants.
  fn discover(&self, child_state: &mut Option<ChildProcess>) -> Result<TargetUrl, Exit> {
    let (root_pid, adopted) = match (child_state.as_ref(), self.existing) {
      (Some(child), _) => (child.pid, false),
      (None, Some(pid)) => (pid, true),
      (None, None) => return Err(failed("provide a command or --target")),
    };
    loop {
      if let Some(signal_number) = self.events.take_signal() {
        return Err(Exit::Signal(signal_number));
      }
      if let Some(code) = child_exit_code(child_state) {
        return Err(Exit::ChildExited(code));
      }
      if adopted && !crate::registry::process_alive(root_pid) {
        return Err(failed(format!(
          "already-running server process {root_pid} exited before startup completed"
        )));
      }
      let discovery = if adopted {
        discovery::discover_existing(root_pid, self.ignore)
      } else {
        discovery::discover_target(root_pid, self.ignore)
      };
      let unready = match discovery {
        Ok(discovery::Discovery::Found(target)) => return Ok(target),
        Ok(discovery::Discovery::Pending(probes)) => probes,
        Err(error) => return Err(failed(error)),
      };
      if Instant::now() >= self.deadline {
        return match unready.as_slice() {
          // A server that answers `/` with neither 2xx nor 3xx, such
          // as an API: chosen once nothing better came by the deadline.
          [sole] => discovery::target(sole).map_err(failed),
          [] => Err(timed_out(
            "no loopback HTTP listener found before timeout; bind to localhost \
             or select --target",
          )),
          _ => Err(timed_out(format!(
            "multiple child HTTP listeners found but none answered GET / with 2xx or 3xx \
             before timeout: {}; select one with --target, or leave a helper server out \
             with --ignore",
            discovery::describe(&unready)
          ))),
        };
      }
      self.events.wait(Some(
        POLL_INTERVAL.min(self.deadline.saturating_duration_since(Instant::now())),
      ));
    }
  }

  /// Sleeps in poll(2) on the signal pipe and route session: every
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
      if let Some(pid) = self.existing {
        if !crate::registry::process_alive(pid) {
          return failed(format!(
            "already-running server process {pid} exited; Porthmeus unpublished its routes"
          ));
        }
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
          "Tailscale ended the Serve session: tailscaled restarted or its Serve config \
           was replaced",
        );
      }
      let timeout = match route {
        Route::Local(_) | Route::Delegated(_) => None,
        Route::Cli(cli) => match cli.step(stdout, self, target, ready) {
          Ok(timeout) => timeout,
          Err(exit) => return exit,
        },
      };
      let timeout = min_timeout(timeout, self.activity.remaining(self.idle_timeout));
      let timeout = if self.existing.is_some() {
        min_timeout(timeout, Some(ADOPTED_POLL_INTERVAL))
      } else {
        timeout
      };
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
    run.check_startup()?;
    let authority = authority(run.dns_name, self.https_port);
    let status = tailscale::read_serve_config(&self.cli).map_err(failed)?;
    run.check_startup()?;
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
      run.announce(stdout, &authority, target)?;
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

fn timed_out(message: impl Into<String>) -> Exit {
  Exit::Failed(Failure::TimedOut(message.into()))
}

/// The authority a published route answers on.
fn authority(dns_name: &str, https_port: u16) -> String {
  format!("{dns_name}:{https_port}")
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
    if !RESERVED_FUNNEL_PORTS.contains(&port) && !taken.contains(&port) && !config.uses_port(port) {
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
  let (mut builder, control) = ChildProcess::command(&command_builder, Some(lock), libc::SIGTERM)?;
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
  crate::sys::hand_terminal(group);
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

  #[test]
  fn serve_capture_bounds_disk_and_preserves_the_final_diagnostic_after_eof() {
    let mut output = unlinked_temp_file().expect("private capture file");
    let (mut capture, mut writer) =
      crate::control::TailCapture::start(&output).expect("bounded collector");
    writer.write_all(b"old-prefix").expect("old diagnostic");
    writer
      .write_all(&vec![b'x'; 200_000])
      .expect("verbose CLI output");
    writer
      .write_all(b"final diagnostic: etag mismatch\n")
      .expect("terminal diagnostic");
    drop(writer);
    capture.finish().expect("drain through EOF");
    assert_eq!(output.metadata().expect("capture metadata").len(), 65536);
    output.rewind().expect("read retained tail");
    let mut tail = String::new();
    output.read_to_string(&mut tail).expect("diagnostic tail");
    assert!(!tail.contains("old-prefix"));
    assert!(tail.ends_with("final diagnostic: etag mismatch\n"));
  }

  #[test]
  fn serve_capture_finish_cannot_hang_on_an_inherited_open_writer() {
    let output = unlinked_temp_file().expect("private capture file");
    let (mut capture, mut writer) =
      crate::control::TailCapture::start(&output).expect("bounded collector");
    writer
      .write_all(b"last available diagnostic")
      .expect("CLI output");
    let (sender, receiver) = std::sync::mpsc::channel();
    let thread = std::thread::spawn(move || {
      sender.send(capture.finish()).expect("completion receiver");
    });
    receiver
      .recv_timeout(Duration::from_secs(2))
      .expect("collector stops even if a descendant retained stdout")
      .expect("all available diagnostics drained");
    drop(writer);
    thread.join().expect("collector owner joined");
  }
}
