//! Managed sessions first; raw listening processes remain a separate inspector.

use crate::control::{self, Session};
use crate::discovery::{self, Listener, ProcessInfo};
use crate::registry::Route;
use crate::signal::Events;
use crate::tailscale;
use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::net::UnixStream;
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};
use unicode_segmentation::UnicodeSegmentation;
use unicode_width::UnicodeWidthStr;

const REFRESH_INTERVAL: Duration = Duration::from_secs(2);
const FULL_SCAN_INTERVAL: Duration = Duration::from_secs(30);
const INSPECT_BUDGET: Duration = Duration::from_secs(2);
const STOP_WORKERS: usize = 4;
const ESCAPE_DELAY: Duration = Duration::from_millis(150);
const MAX_CLUSTER_BYTES: usize = 256;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Managed {
  id: String,
  directory: String,
  command: Vec<String>,
  primary: Option<Route>,
  helpers: Vec<Route>,
}

impl From<Session> for Managed {
  fn from(session: Session) -> Self {
    Self {
      id: session.session_id,
      directory: session.cwd.to_string_lossy().into_owned(),
      command: session.command,
      primary: session.primary_route,
      helpers: session.helper_routes,
    }
  }
}

impl Managed {
  fn effect(&self) -> &'static str {
    if self.command.is_empty() {
      "Unpublish attachment (external server stays running)"
    } else {
      "Stop server and remove its routes"
    }
  }

  fn project(&self) -> &str {
    self
      .directory
      .rsplit('/')
      .find(|part| !part.is_empty())
      .unwrap_or("/")
  }

  fn url(&self) -> &str {
    self
      .primary
      .as_ref()
      .map_or("starting", |route| route.url.as_str())
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ListenerRow {
  process: ProcessInfo,
  directory: String,
  endpoints: Vec<String>,
  urls: Vec<String>,
  first_port: u16,
  separate_group: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum View {
  Managed,
  Listeners,
}

#[derive(Debug)]
enum Load {
  Loading,
  Ready,
  Failed(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Signal {
  Terminate,
  Kill,
}

impl Signal {
  fn name(self) -> &'static str {
    match self {
      Self::Terminate => "SIGTERM",
      Self::Kill => "SIGKILL",
    }
  }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Target {
  Managed(Managed),
  Listener(ListenerRow, Signal),
}

impl Target {
  fn identity(&self) -> String {
    match self {
      Self::Managed(row) => row.id.clone(),
      Self::Listener(row, _) => format!("PID {}", row.process.pid),
    }
  }
}

#[derive(Debug)]
struct Outcome {
  index: usize,
  result: Result<String, String>,
}

#[derive(Debug)]
struct Batch {
  targets: Vec<Target>,
  next: usize,
  active: usize,
  outcomes: Vec<Outcome>,
  quit_when_done: bool,
}

#[derive(Debug)]
enum Flow {
  Idle,
  Review(Vec<Target>),
  Running(Batch),
  Finished {
    targets: Vec<Target>,
    outcomes: Vec<Outcome>,
  },
}

struct State {
  view: View,
  managed: Vec<Managed>,
  managed_load: Load,
  selected_id: Option<String>,
  marks: BTreeMap<String, Managed>,
  listeners: Vec<ListenerRow>,
  listener_load: Load,
  listener_note: Option<String>,
  selected_pid: Option<u32>,
  terminated: Vec<ProcessInfo>,
  flow: Flow,
  message: String,
  detail_offset: usize,
}

impl State {
  fn new() -> Self {
    Self {
      view: View::Managed,
      managed: Vec::new(),
      managed_load: Load::Loading,
      selected_id: None,
      marks: BTreeMap::new(),
      listeners: Vec::new(),
      listener_load: Load::Loading,
      listener_note: None,
      selected_pid: None,
      terminated: Vec::new(),
      flow: Flow::Idle,
      message: String::new(),
      detail_offset: 0,
    }
  }

  fn update_managed(&mut self, result: Result<Vec<Managed>, String>) {
    match result {
      Ok(rows) => {
        self.selected_id = preserve_selection(
          self.selected_id.as_deref(),
          rows.iter().map(|row| row.id.as_str()),
        );
        self.managed = rows;
        self.managed_load = Load::Ready;
      }
      Err(error) => self.managed_load = Load::Failed(error),
    }
  }

  fn update_listeners(&mut self, result: Result<Option<ListenerSnapshot>, String>) {
    match result {
      Ok(Some(ListenerSnapshot { rows, route_error })) => {
        self.selected_pid = self
          .selected_pid
          .filter(|pid| rows.iter().any(|row| row.process.pid == *pid))
          .or_else(|| rows.first().map(|row| row.process.pid));
        self
          .terminated
          .retain(|process| rows.iter().any(|row| row.process == *process));
        self.listeners = rows;
        self.listener_load = Load::Ready;
        self.listener_note = route_error;
      }
      Ok(None) => self.listener_load = Load::Ready,
      Err(error) => self.listener_load = Load::Failed(error),
    }
  }

  fn selected_managed(&self) -> Option<&Managed> {
    self
      .managed
      .iter()
      .find(|row| Some(&row.id) == self.selected_id.as_ref())
  }

  fn selected_listener(&self) -> Option<&ListenerRow> {
    self
      .listeners
      .iter()
      .find(|row| Some(row.process.pid) == self.selected_pid)
  }

  fn handle(&mut self, key: Key) -> Action {
    if matches!(self.flow, Flow::Review(_)) {
      if matches!(key, Key::DetailUp | Key::DetailDown) {
        self.scroll_details(key);
        return Action::None;
      }
      let Flow::Review(targets) = std::mem::replace(&mut self.flow, Flow::Idle) else {
        unreachable!();
      };
      self.detail_offset = 0;
      if key == Key::Yes {
        self.flow = Flow::Running(Batch {
          targets,
          next: 0,
          active: 0,
          outcomes: Vec::new(),
          quit_when_done: false,
        });
      } else {
        self.message = "Cancelled. No stop requested.".into();
      }
      return Action::None;
    }
    match key {
      Key::Quit | Key::Escape => {
        if let Flow::Running(batch) = &mut self.flow {
          batch.quit_when_done = true;
        } else {
          return Action::Quit;
        }
      }
      Key::Refresh => return Action::Refresh,
      Key::Tab => {
        self.view = match self.view {
          View::Managed => View::Listeners,
          View::Listeners => View::Managed,
        };
        self.detail_offset = 0;
        return Action::Refresh;
      }
      Key::Up | Key::Down | Key::Home | Key::End => {
        match self.view {
          View::Managed => {
            self.selected_id =
              navigate(&self.managed, self.selected_id.as_ref(), |row| &row.id, key);
          }
          View::Listeners => {
            self.selected_pid = navigate(
              &self.listeners,
              self.selected_pid.as_ref(),
              |row| &row.process.pid,
              key,
            );
          }
        }
        self.detail_offset = 0;
      }
      Key::Mark if self.view == View::Managed => {
        if let Some(row) = self.selected_managed().cloned() {
          if self.marks.remove(&row.id).is_none() {
            self.marks.insert(row.id.clone(), row);
          }
        }
      }
      Key::All if self.view == View::Managed => {
        let all_marked = self
          .managed
          .iter()
          .all(|row| self.marks.contains_key(&row.id));
        for row in &self.managed {
          if all_marked {
            self.marks.remove(&row.id);
          } else {
            self.marks.insert(row.id.clone(), row.clone());
          }
        }
      }
      Key::Clear if self.view == View::Managed => self.marks.clear(),
      Key::Dismiss if matches!(self.flow, Flow::Finished { .. }) => {
        self.flow = Flow::Idle;
        self.detail_offset = 0;
      }
      Key::Stop if !matches!(self.flow, Flow::Running(_)) => {
        let targets = match self.view {
          View::Managed if matches!(self.managed_load, Load::Ready) => {
            plan_managed(&self.managed, &self.marks, self.selected_id.as_deref())
          }
          View::Listeners if matches!(self.listener_load, Load::Ready) => self
            .selected_listener()
            .map(|row| {
              let signal = if self.terminated.contains(&row.process) {
                Signal::Kill
              } else {
                Signal::Terminate
              };
              vec![Target::Listener(row.clone(), signal)]
            })
            .unwrap_or_default(),
          View::Managed | View::Listeners => {
            self.message = "Refresh must succeed before reviewing a stop.".into();
            return Action::None;
          }
        };
        if !targets.is_empty() {
          self.flow = Flow::Review(targets);
          self.detail_offset = 0;
          self.message.clear();
        }
      }
      Key::DetailUp | Key::DetailDown => self.scroll_details(key),
      Key::Mark | Key::All | Key::Clear | Key::Dismiss | Key::Stop | Key::Yes | Key::Other => {}
    }
    Action::None
  }

  fn scroll_details(&mut self, key: Key) {
    self.detail_offset = match key {
      Key::DetailUp => self.detail_offset.saturating_sub(1),
      _ => self.detail_offset.saturating_add(1),
    };
  }

  fn complete(&mut self, outcome: Outcome) -> bool {
    let Flow::Running(batch) = &mut self.flow else {
      return false;
    };
    if let Some(target) = batch.targets.get(outcome.index) {
      match target {
        Target::Managed(row) if outcome.result.is_ok() => {
          self.marks.remove(&row.id);
        }
        Target::Managed(row) => {
          self.marks.insert(row.id.clone(), row.clone());
        }
        Target::Listener(row, Signal::Terminate) if outcome.result.is_ok() => {
          if !self.terminated.contains(&row.process) {
            self.terminated.push(row.process.clone());
          }
        }
        Target::Listener(_, Signal::Terminate | Signal::Kill) => {}
      }
    }
    batch.active = batch.active.saturating_sub(1);
    batch.outcomes.push(outcome);
    if batch.outcomes.len() == batch.targets.len() {
      let Flow::Running(mut batch) = std::mem::replace(&mut self.flow, Flow::Idle) else {
        unreachable!();
      };
      batch.outcomes.sort_by_key(|outcome| outcome.index);
      let quit_when_done = batch.quit_when_done;
      self.flow = Flow::Finished {
        targets: batch.targets,
        outcomes: batch.outcomes,
      };
      self.detail_offset = 0;
      return quit_when_done;
    }
    false
  }
}

fn preserve_selection<'a>(
  selected: Option<&str>,
  ids: impl Iterator<Item = &'a str>,
) -> Option<String> {
  let mut first = None;
  for id in ids {
    if Some(id) == selected {
      return Some(id.to_string());
    }
    if first.is_none() {
      first = Some(id.to_string());
    }
  }
  first
}

fn navigate<T, K: Clone + PartialEq>(
  rows: &[T],
  selected: Option<&K>,
  identity: impl Fn(&T) -> &K,
  key: Key,
) -> Option<K> {
  let index = rows
    .iter()
    .position(|row| Some(identity(row)) == selected)
    .unwrap_or(0);
  let last = rows.len().saturating_sub(1);
  let index = match key {
    Key::Up => index.saturating_sub(1),
    Key::Down => index.saturating_add(1).min(last),
    Key::Home => 0,
    Key::End => last,
    _ => index,
  };
  rows.get(index).map(|row| identity(row).clone())
}

fn plan_managed(
  rows: &[Managed],
  marks: &BTreeMap<String, Managed>,
  selected: Option<&str>,
) -> Vec<Target> {
  if !marks.is_empty() {
    return marks.values().cloned().map(Target::Managed).collect();
  }
  rows
    .iter()
    .filter(|row| Some(row.id.as_str()) == selected)
    .cloned()
    .map(Target::Managed)
    .collect()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Key {
  Up,
  Down,
  Home,
  End,
  Stop,
  Refresh,
  Mark,
  All,
  Clear,
  Dismiss,
  Tab,
  DetailUp,
  DetailDown,
  Yes,
  Quit,
  Escape,
  Other,
}

#[derive(Default)]
enum Input {
  #[default]
  Ground,
  Escape,
  Sequence {
    bytes: [u8; 32],
    length: usize,
  },
  DiscardSequence,
}

#[derive(Default)]
struct Decoder {
  input: Input,
}

impl Decoder {
  fn feed(&mut self, bytes: &[u8]) -> Vec<Key> {
    let mut keys = Vec::new();
    for &byte in bytes {
      match &mut self.input {
        Input::Ground => {
          if byte == 0x1b {
            self.input = Input::Escape;
          } else {
            keys.push(byte_key(byte));
          }
        }
        Input::Escape => {
          if matches!(byte, b'[' | b'O') {
            let mut bytes = [0; 32];
            bytes[..2].copy_from_slice(&[0x1b, byte]);
            self.input = Input::Sequence { bytes, length: 2 };
          } else {
            keys.push(Key::Escape);
            if byte != 0x1b {
              self.input = Input::Ground;
              keys.push(byte_key(byte));
            }
          }
        }
        Input::Sequence { bytes, length } => {
          if byte == 0x1b {
            keys.push(Key::Other);
            self.input = Input::Escape;
          } else if (0x40..=0x7e).contains(&byte) {
            bytes[*length] = byte;
            keys.push(sequence_key(&bytes[..=*length]));
            self.input = Input::Ground;
          } else if *length + 1 < bytes.len() {
            bytes[*length] = byte;
            *length += 1;
          } else {
            self.input = Input::DiscardSequence;
          }
        }
        Input::DiscardSequence => {
          if byte == 0x1b {
            keys.push(Key::Other);
            self.input = Input::Escape;
          } else if (0x40..=0x7e).contains(&byte) {
            keys.push(Key::Other);
            self.input = Input::Ground;
          }
        }
      }
    }
    keys
  }

  fn awaiting_escape(&self) -> bool {
    matches!(self.input, Input::Escape)
  }

  fn expire_escape(&mut self) -> Option<Key> {
    if self.awaiting_escape() {
      self.input = Input::Ground;
      Some(Key::Escape)
    } else {
      None
    }
  }
}

fn sequence_key(bytes: &[u8]) -> Key {
  match bytes {
    [0x1b, b'[' | b'O', b'A'] => Key::Up,
    [0x1b, b'[' | b'O', b'B'] => Key::Down,
    [0x1b, b'[' | b'O', b'H'] | [0x1b, b'[', b'1' | b'7', b'~'] => Key::Home,
    [0x1b, b'[' | b'O', b'F'] | [0x1b, b'[', b'4' | b'8', b'~'] => Key::End,
    [0x1b, b'[', b'3', b'~'] => Key::Stop,
    [0x1b, b'[', b'5', b'~'] => Key::DetailUp,
    [0x1b, b'[', b'6', b'~'] => Key::DetailDown,
    _ => Key::Other,
  }
}

fn byte_key(byte: u8) -> Key {
  match byte {
    b'k' => Key::Up,
    b'j' => Key::Down,
    b'g' => Key::Home,
    b'G' => Key::End,
    b'x' | b'd' => Key::Stop,
    b'r' => Key::Refresh,
    b' ' => Key::Mark,
    b'a' => Key::All,
    b'c' => Key::Clear,
    b'\r' | b'\n' => Key::Dismiss,
    b'\t' => Key::Tab,
    b'[' => Key::DetailUp,
    b']' => Key::DetailDown,
    b'y' | b'Y' => Key::Yes,
    b'q' | 0x03 | 0x04 => Key::Quit,
    _ => Key::Other,
  }
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
  None,
  Refresh,
  Quit,
}

struct InspectRequest {
  listeners: bool,
  force: bool,
}

struct ListenerSnapshot {
  rows: Vec<ListenerRow>,
  route_error: Option<String>,
}

enum Event {
  Managed(Result<Vec<Managed>, String>),
  Listeners(Result<Option<ListenerSnapshot>, String>),
  Inspected,
  Stopped(Outcome),
}

#[derive(Clone)]
struct Output {
  events: mpsc::Sender<Event>,
  wake: Arc<UnixStream>,
}

impl Output {
  fn send(&self, event: Event) {
    if self.events.send(event).is_ok() {
      let _ = self.wake.as_ref().write(&[1]);
    }
  }
}

struct Workers {
  inspect: mpsc::SyncSender<InspectRequest>,
  stop: mpsc::SyncSender<(usize, Target)>,
  events: mpsc::Receiver<Event>,
  wake: UnixStream,
  inspecting: bool,
  force_pending: bool,
}

impl Workers {
  fn start() -> Result<Self, String> {
    let (wake, notify) = UnixStream::pair().map_err(|error| error.to_string())?;
    wake
      .set_nonblocking(true)
      .map_err(|error| error.to_string())?;
    notify
      .set_nonblocking(true)
      .map_err(|error| error.to_string())?;
    let (events_tx, events) = mpsc::channel();
    let output = Output {
      events: events_tx,
      wake: Arc::new(notify),
    };
    let (inspect, requests) = mpsc::sync_channel::<InspectRequest>(1);
    let inspect_output = output.clone();
    std::thread::Builder::new()
      .name("dashboard-inspect".into())
      .spawn(move || {
        let mut cache = ListenerCache::default();
        while let Ok(request) = requests.recv() {
          inspect_output.send(Event::Managed(inspect_managed()));
          if request.listeners {
            inspect_output.send(Event::Listeners(cache.refresh(request.force)));
          }
          inspect_output.send(Event::Inspected);
        }
      })
      .map_err(|error| format!("start dashboard inspector: {error}"))?;
    let (stop, requests) = mpsc::sync_channel::<(usize, Target)>(STOP_WORKERS);
    let requests = Arc::new(Mutex::new(requests));
    for index in 0..STOP_WORKERS {
      let requests = Arc::clone(&requests);
      let output = output.clone();
      std::thread::Builder::new()
        .name(format!("dashboard-stop-{index}"))
        .spawn(move || loop {
          let task = match requests.lock() {
            Ok(receiver) => receiver.recv(),
            Err(_) => return,
          };
          let Ok((index, target)) = task else { return };
          let result = execute_stop(&target);
          output.send(Event::Stopped(Outcome { index, result }));
        })
        .map_err(|error| format!("start dashboard stop worker: {error}"))?;
    }
    Ok(Self {
      inspect,
      stop,
      events,
      wake,
      inspecting: false,
      force_pending: false,
    })
  }

  fn refresh(&mut self, view: View, force: bool) -> Result<(), String> {
    self.force_pending |= force;
    if !self.inspecting {
      self
        .inspect
        .send(InspectRequest {
          listeners: view == View::Listeners,
          force: self.force_pending,
        })
        .map_err(|_| "dashboard inspector stopped".to_string())?;
      self.force_pending = false;
      self.inspecting = true;
    }
    Ok(())
  }

  fn dispatch(&self, flow: &mut Flow) -> Result<(), String> {
    if let Flow::Running(batch) = flow {
      while batch.active < STOP_WORKERS && batch.next < batch.targets.len() {
        let target = batch.targets[batch.next].clone();
        self
          .stop
          .send((batch.next, target))
          .map_err(|_| "dashboard stop workers stopped".to_string())?;
        batch.next += 1;
        batch.active += 1;
      }
    }
    Ok(())
  }

  fn drain(&mut self) {
    let mut buffer = [0u8; 64];
    while self.wake.read(&mut buffer).is_ok_and(|read| read > 0) {}
  }
}

fn inspect_managed() -> Result<Vec<Managed>, String> {
  control::sessions(Some(Instant::now() + INSPECT_BUDGET))
    .map(|sessions| sessions.into_iter().map(Managed::from).collect())
    .map_err(|error| error.to_string())
}

#[derive(Default)]
struct ListenerCache {
  signature: String,
  scanned_at: Option<Instant>,
  routes_failed: bool,
}

impl ListenerCache {
  fn refresh(&mut self, force: bool) -> Result<Option<ListenerSnapshot>, String> {
    let signature = discovery::listen_signature()?;
    let fresh = self
      .scanned_at
      .is_some_and(|at| at.elapsed() < FULL_SCAN_INTERVAL);
    if !force && !self.routes_failed && fresh && signature == self.signature {
      return Ok(None);
    }
    let listeners = discovery::all_listeners()?;
    let processes = discovery::process_table();
    // Explicit refresh always reads Serve config, even with identical sockets.
    let routes = tailscale::Tailscale::connect(None)
      .and_then(|tailscale| tailscale.serve_config())
      .map(|config| config.loopback_routes());
    let (routes, route_error) = match routes {
      Ok(routes) => (routes, None),
      Err(error) => (
        Vec::new(),
        Some(format!("Tailscale URLs unavailable: {error}")),
      ),
    };
    let own_group = u32::try_from(unsafe { libc::getpgrp() }).ok();
    let mut rows = listener_rows(
      &processes,
      &listeners,
      &routes,
      std::process::id(),
      own_group,
    );
    let pids: Vec<u32> = rows.iter().map(|row| row.process.pid).collect();
    let directories = discovery::working_directories(&pids);
    for row in &mut rows {
      if let Some(directory) = directories.get(&row.process.pid) {
        row.directory.clone_from(directory);
      }
    }
    self.signature = signature;
    self.scanned_at = Some(Instant::now());
    self.routes_failed = route_error.is_some();
    Ok(Some(ListenerSnapshot { rows, route_error }))
  }
}

fn listener_rows(
  processes: &[ProcessInfo],
  listeners: &[Listener],
  routes: &[(u16, String)],
  own_pid: u32,
  own_group: Option<u32>,
) -> Vec<ListenerRow> {
  let by_pid: HashMap<u32, &ProcessInfo> = processes.iter().map(|p| (p.pid, p)).collect();
  let mut by_process: HashMap<u32, Vec<&Listener>> = HashMap::new();
  for listener in listeners {
    if listener.pid != own_pid {
      by_process.entry(listener.pid).or_default().push(listener);
    }
  }
  let mut rows = Vec::new();
  for (pid, mut listeners) in by_process {
    let Some(process) = by_pid.get(&pid) else {
      continue;
    };
    listeners.sort_by_key(|listener| listener.port);
    let mut endpoints: Vec<String> = listeners.iter().map(|l| endpoint(l.ip, l.port)).collect();
    endpoints.dedup();
    let mut urls: Vec<String> = listeners
      .iter()
      .filter(|listener| listener.ip.is_loopback() || listener.ip.is_unspecified())
      .flat_map(|listener| {
        routes
          .iter()
          .filter(move |(port, _)| *port == listener.port)
      })
      .map(|(_, url)| url.clone())
      .collect();
    urls.sort();
    urls.dedup();
    rows.push(ListenerRow {
      process: (*process).clone(),
      directory: String::new(),
      first_port: listeners.first().map_or(0, |listener| listener.port),
      separate_group: process.pgid == pid && Some(pid) != own_group,
      endpoints,
      urls,
    });
  }
  rows.sort_by_key(|row| (row.first_port, row.process.pid));
  rows
}

fn execute_stop(target: &Target) -> Result<String, String> {
  match target {
    Target::Managed(row) => control::stop_session(&row.id)
      .map(|()| row.effect().to_string())
      .map_err(|error| error.to_string()),
    Target::Listener(row, signal) => signal_listener(row, *signal),
  }
}

fn signal_listener(row: &ListenerRow, signal: Signal) -> Result<String, String> {
  let pid = row.process.pid;
  if pid <= 1 || pid == std::process::id() {
    return Err(format!("Refusing to signal {pid}."));
  }
  let processes = discovery::process_table();
  if !processes.contains(&row.process) {
    return Err(format!(
      "PID {pid} exited or changed; refresh before retrying."
    ));
  }
  let own_group = u32::try_from(unsafe { libc::getpgrp() }).ok();
  let group = row.separate_group && Some(pid) != own_group;
  let number = match signal {
    Signal::Terminate => libc::SIGTERM,
    Signal::Kill => libc::SIGKILL,
  };
  let sent = if group {
    crate::signal::signal_process_group(pid, number)
  } else {
    crate::signal::signal_pid(pid, number)
  };
  if !sent {
    return Err(format!(
      "Could not signal {pid}: {}",
      std::io::Error::last_os_error()
    ));
  }
  let scope = if group { "process group" } else { "process" };
  Ok(format!(
    "Sent {} to {scope} {pid}; exit/route cleanup not verified.",
    signal.name()
  ))
}

fn endpoint(ip: IpAddr, port: u16) -> String {
  if ip.is_unspecified() {
    return format!("*:{port}");
  }
  match ip {
    IpAddr::V4(v4) => format!("{v4}:{port}"),
    IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
      Some(v4) => format!("{v4}:{port}"),
      None => format!("[{v6}]:{port}"),
    },
  }
}

pub fn run() -> i32 {
  let mut state = State::new();
  let mut stdout = std::io::stdout();
  if !terminal::is_tty() {
    state.update_managed(inspect_managed());
    let failed = matches!(state.managed_load, Load::Failed(_));
    return match print_table(&mut stdout, &state) {
      Ok(()) => i32::from(failed),
      Err(error) => {
        eprintln!("porthmeus: {error}");
        1
      }
    };
  }
  let outcome = interactive(&mut state, &mut stdout);
  match outcome {
    Ok(()) => 0,
    Err(error) => {
      eprintln!("porthmeus: {}", safe_text(&error));
      1
    }
  }
}

fn interactive(state: &mut State, stdout: &mut dyn Write) -> Result<(), String> {
  let events = Events::install(&[libc::SIGWINCH])?;
  let _terminal = terminal::Raw::enter()?;
  let mut workers = Workers::start()?;
  let mut next_refresh = Instant::now();
  let mut input = [0u8; 64];
  let mut decoder = Decoder::default();
  let mut escape_deadline: Option<Instant> = None;
  loop {
    if Instant::now() >= next_refresh || workers.force_pending && !workers.inspecting {
      workers.refresh(state.view, false)?;
      next_refresh = Instant::now() + REFRESH_INTERVAL;
    }
    workers.dispatch(&mut state.flow)?;
    render(stdout, state).map_err(|error| error.to_string())?;
    let now = Instant::now();
    let deadline = escape_deadline.map_or(next_refresh, |deadline| deadline.min(next_refresh));
    let timeout = deadline.saturating_duration_since(now);
    let [input_ready, results_ready] = events.wait_with(
      &[libc::STDIN_FILENO, workers.wake.as_raw_fd()],
      Some(timeout),
    );
    if events.take_signal().is_some() {
      return Ok(());
    }
    if results_ready {
      workers.drain();
      while let Ok(event) = workers.events.try_recv() {
        match event {
          Event::Managed(result) => state.update_managed(result),
          Event::Listeners(result) => state.update_listeners(result),
          Event::Inspected => workers.inspecting = false,
          Event::Stopped(outcome) => {
            if state.complete(outcome) {
              return Ok(());
            }
            workers.force_pending = true;
          }
        }
      }
    }
    let mut input_keys = Vec::new();
    if input_ready {
      let read = unsafe { libc::read(libc::STDIN_FILENO, input.as_mut_ptr().cast(), input.len()) };
      let Ok(read) = usize::try_from(read) else {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::Interrupted {
          continue;
        }
        return Err(format!("read terminal: {error}"));
      };
      if read == 0 {
        return Ok(());
      }
      input_keys = decoder.feed(&input[..read]);
      escape_deadline = decoder
        .awaiting_escape()
        .then(|| Instant::now() + ESCAPE_DELAY);
    }
    if escape_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
      input_keys.extend(decoder.expire_escape());
      escape_deadline = None;
    }
    for key in input_keys {
      match state.handle(key) {
        Action::Quit => return Ok(()),
        Action::Refresh => workers.refresh(state.view, true)?,
        Action::None => {}
      }
    }
  }
}

fn safe_text(text: &str) -> String {
  let mut safe = String::with_capacity(text.len());
  for character in text.chars() {
    if character.is_control()
      || matches!(
        character,
        '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' |
        '\u{2066}'..='\u{2069}'
      )
    {
      safe.extend(character.escape_default());
    } else {
      safe.push(character);
    }
  }
  safe
}

/// Layout never splits a grapheme or emits an unbounded invisible cluster.
/// A positive width and byte cap bound each rendered line by its column budget.
fn display_units(text: &str) -> impl Iterator<Item = (&str, usize)> {
  text.graphemes(true).map(|cluster| {
    if cluster.len() > MAX_CLUSTER_BYTES {
      return ("?", 1);
    }
    let columns = UnicodeWidthStr::width(cluster);
    if columns == 0 {
      ("?", 1)
    } else {
      (cluster, columns)
    }
  })
}

fn fit(text: &str, width: usize) -> String {
  if width == 0 {
    return String::new();
  }
  let mut used = 0;
  let mut previous_boundary = 0;
  let mut fitted = String::new();
  for (cluster, columns) in display_units(text) {
    if columns > width - used {
      if used == width {
        fitted.truncate(previous_boundary);
      }
      fitted.push('~');
      return fitted;
    }
    previous_boundary = fitted.len();
    used += columns;
    fitted.push_str(cluster);
  }
  fitted
}

fn wrapped(text: &str, width: usize) -> Vec<String> {
  let text = safe_text(text);
  let width = width.max(1);
  let mut lines = Vec::new();
  let mut line = String::new();
  let mut used = 0;
  for (cluster, columns) in display_units(&text) {
    let (cluster, columns) = if columns > width {
      ("?", 1)
    } else {
      (cluster, columns)
    };
    if columns > width - used {
      lines.push(std::mem::take(&mut line));
      used = 0;
    }
    used += columns;
    line.push_str(cluster);
  }
  if !line.is_empty() || lines.is_empty() {
    lines.push(line);
  }
  lines
}

fn managed_details(row: &Managed) -> Vec<String> {
  let mut lines = vec![
    row.effect().to_string(),
    format!("Session: {}", row.id),
    format!("Project: {}", row.directory),
    format!("Command argv: {:?}", row.command),
    format!("URL: {}", row.url()),
  ];
  if let Some(route) = &row.primary {
    lines.push(format!("Local app port: {}", route.local_port));
  }
  for route in &row.helpers {
    lines.push(format!("Helper :{}  {}", route.local_port, route.url));
  }
  lines
}

fn listener_details(row: &ListenerRow, signal: Signal) -> Vec<String> {
  let scope = if row.separate_group {
    "group"
  } else {
    "process"
  };
  vec![
    format!("Manual {} to {scope} {}", signal.name(), row.process.pid),
    "Not managed ownership. This may be a managed helper.".into(),
    "No route cleanup is promised. Prefer Managed sessions.".into(),
    format!("Project: {}", row.directory),
    format!("Command: {}", row.process.command),
    format!("Listen: {}", row.endpoints.join(" ")),
    format!("URLs: {}", row.urls.join(" ")),
  ]
}

fn target_details(target: &Target) -> Vec<String> {
  match target {
    Target::Managed(row) => managed_details(row),
    Target::Listener(row, signal) => listener_details(row, *signal),
  }
}

fn review_heading(targets: &[Target]) -> String {
  if targets
    .iter()
    .all(|target| matches!(target, Target::Managed(_)))
  {
    format!("Review {} managed sessions", targets.len())
  } else {
    "Review manual process signal".into()
  }
}

fn review_scope(targets: &[Target]) -> String {
  let servers = targets
    .iter()
    .filter(|target| matches!(target, Target::Managed(row) if !row.command.is_empty()))
    .count();
  let attachments = targets
    .iter()
    .filter(|target| matches!(target, Target::Managed(row) if row.command.is_empty()))
    .count();
  if servers + attachments == targets.len() {
    format!("Stop {servers} servers; unpublish {attachments} attachments.")
  } else {
    "Only this explicit process/group; not a managed batch.".into()
  }
}

fn outcome_summary(outcomes: &[Outcome]) -> String {
  let failed = outcomes
    .iter()
    .filter(|outcome| outcome.result.is_err())
    .count();
  format!(
    "Completed: {} succeeded; {failed} failed.",
    outcomes.len() - failed
  )
}

fn detail_lines(state: &State) -> Vec<String> {
  let mut lines = match &state.flow {
    Flow::Review(targets) => {
      let mut lines = vec![
        review_heading(targets),
        review_scope(targets),
        "Frozen identities; new/restarted sessions are excluded.".into(),
      ];
      for target in targets {
        lines.push(String::new());
        lines.extend(target_details(target));
      }
      lines
    }
    Flow::Running(batch) => {
      let mut lines = vec![format!(
        "Stopping {}/{} ({} active; up to 10s per session)",
        batch.outcomes.len(),
        batch.targets.len(),
        batch.active,
      )];
      append_outcomes(&mut lines, &batch.targets, &batch.outcomes);
      for target in batch.targets.iter().skip(batch.next) {
        lines.push(format!("queued: {}", target.identity()));
      }
      lines
    }
    Flow::Finished { targets, outcomes } => {
      let mut lines = vec![outcome_summary(outcomes)];
      append_outcomes(&mut lines, targets, outcomes);
      lines
    }
    Flow::Idle => match state.view {
      View::Managed => state
        .selected_managed()
        .map(managed_details)
        .unwrap_or_default(),
      View::Listeners => state
        .selected_listener()
        .map(|row| listener_details(row, Signal::Terminate))
        .unwrap_or_default(),
    },
  };
  let load = match state.view {
    View::Managed => &state.managed_load,
    View::Listeners => &state.listener_load,
  };
  if let Load::Failed(error) = load {
    lines.push(format!("Refresh failed (stale rows): {error}"));
  }
  if state.view == View::Listeners {
    if let Some(note) = &state.listener_note {
      lines.push(note.clone());
    }
  }
  lines
}

fn append_outcomes(lines: &mut Vec<String>, targets: &[Target], outcomes: &[Outcome]) {
  for outcome in outcomes {
    if let Some(target) = targets.get(outcome.index) {
      let (status, message) = match &outcome.result {
        Ok(message) => ("OK", message),
        Err(message) => ("FAILED", message),
      };
      lines.push(format!("{status} {}: {message}", target.identity()));
    }
  }
}

fn status_line(state: &State) -> String {
  match &state.flow {
    Flow::Review(targets) => review_heading(targets),
    Flow::Running(batch) => format!("Stopping {}/{}", batch.outcomes.len(), batch.targets.len()),
    Flow::Finished { outcomes, .. } => outcome_summary(outcomes),
    Flow::Idle => {
      if !state.message.is_empty() {
        return state.message.clone();
      }
      let load = match state.view {
        View::Managed => &state.managed_load,
        View::Listeners => &state.listener_load,
      };
      match load {
        Load::Loading => match state.view {
          View::Managed => "Loading managed sessions...".into(),
          View::Listeners => "Loading all listeners...".into(),
        },
        Load::Failed(error) => format!("Refresh failed (stale rows): {error}"),
        Load::Ready => match state.view {
          View::Managed => "Managed control only; no HTTP keepalive traffic.".into(),
          View::Listeners => "All listeners; never included in managed batches.".into(),
        },
      }
    }
  }
}

fn action_hints(state: &State, width: usize) -> &'static str {
  match &state.flow {
    Flow::Review(_) if width < 48 => "y confirm | Esc cancel | [] more",
    Flow::Review(_) => "y confirm entire batch | [/] scroll | other keys cancel",
    Flow::Running(_) => "q quit after stops | [/] results",
    Flow::Finished { .. } => "Enter dismiss | [/] results | x review | q quit",
    Flow::Idle => match state.view {
      View::Managed if width < 48 => "x review | q quit | Space/a mark",
      View::Managed => "Space mark | a all | x review | Tab view | r refresh | q quit",
      View::Listeners => "x signal | Tab managed | q quit | r refresh",
    },
  }
}

struct Line {
  text: String,
  style: &'static str,
}

impl Line {
  fn new(text: impl Into<String>, style: &'static str) -> Self {
    Self {
      text: safe_text(&text.into()),
      style,
    }
  }
}

fn list_lines(state: &State, width: usize, height: usize) -> Vec<Line> {
  let (count, selected) = match state.view {
    View::Managed => (
      state.managed.len(),
      state
        .managed
        .iter()
        .position(|row| Some(&row.id) == state.selected_id.as_ref())
        .unwrap_or(0),
    ),
    View::Listeners => (
      state.listeners.len(),
      state
        .listeners
        .iter()
        .position(|row| Some(row.process.pid) == state.selected_pid)
        .unwrap_or(0),
    ),
  };
  if count == 0 {
    let text = match state.view {
      View::Managed => match state.managed_load {
        Load::Ready => "No managed sessions.",
        Load::Loading => "Loading managed sessions...",
        Load::Failed(_) => "Managed sessions unavailable; refresh failed.",
      },
      View::Listeners => match state.listener_load {
        Load::Ready => "No listening TCP processes.",
        Load::Loading => "Loading all listeners...",
        Load::Failed(_) => "Listeners unavailable; refresh failed.",
      },
    };
    return vec![Line::new(fit(text, width), "")];
  }
  let offset = selected.saturating_sub(height.saturating_sub(1));
  (offset..offset.saturating_add(height).min(count))
    .map(|index| {
      let text = match state.view {
        View::Managed => {
          let row = &state.managed[index];
          let mark = if state.marks.contains_key(&row.id) {
            "*"
          } else {
            " "
          };
          let kind = if row.command.is_empty() {
            "attachment"
          } else {
            "server"
          };
          format!(
            "[{mark}] {} | {kind} | {} | {}",
            row.project(),
            row.command.join(" "),
            row.url(),
          )
        }
        View::Listeners => {
          let row = &state.listeners[index];
          format!(
            "{} | {} | {}",
            row.process.pid,
            row.endpoints.join(" "),
            row.process.command,
          )
        }
      };
      let cursor = if index == selected { ">" } else { " " };
      Line::new(
        format!("{cursor} {text}"),
        if index == selected { "\x1b[7m" } else { "" },
      )
    })
    .collect()
}

fn frame_lines(state: &mut State, width: usize, height: usize) -> Vec<Line> {
  let title = match state.view {
    View::Managed => "PORTHMEUS / Managed sessions",
    View::Listeners => "PORTHMEUS / All listeners (manual controls)",
  };
  let summary = match state.view {
    View::Managed => format!(
      "{} managed | {} marked",
      state.managed.len(),
      state.marks.len()
    ),
    View::Listeners => format!(
      "{} listening processes | managed batches excluded",
      state.listeners.len()
    ),
  };
  let mut lines = vec![
    Line::new(title, "\x1b[1;36m"),
    Line::new(summary, "\x1b[2m"),
  ];
  let body_height = height.saturating_sub(5);
  let wide = width >= 96;
  let list_width = if wide { width * 45 / 100 } else { width };
  let detail_width = if wide {
    width.saturating_sub(list_width + 3)
  } else {
    width
  };
  let list_height = if wide {
    body_height
  } else {
    (body_height / 3).clamp(1, 6).min(body_height)
  };
  let detail_height = if wide {
    body_height
  } else {
    body_height.saturating_sub(list_height)
  };
  let list = list_lines(state, list_width, list_height);
  let details: Vec<String> = detail_lines(state)
    .iter()
    .flat_map(|line| wrapped(line, detail_width))
    .collect();
  state.detail_offset = state
    .detail_offset
    .min(details.len().saturating_sub(detail_height.max(1)));
  let details: Vec<&str> = details
    .iter()
    .skip(state.detail_offset)
    .take(detail_height)
    .map(String::as_str)
    .collect();
  if wide {
    for index in 0..body_height {
      let left = list.get(index);
      let text = left.map_or("", |line| line.text.as_str());
      let text = fit(text, list_width);
      let padding = list_width.saturating_sub(UnicodeWidthStr::width(text.as_str()));
      let right = details.get(index).copied().unwrap_or("");
      lines.push(Line::new(
        format!("{text}{} | {right}", " ".repeat(padding)),
        left.map_or("", |line| line.style),
      ));
    }
  } else {
    lines.extend(list.into_iter().take(list_height));
    while lines.len() < 2 + list_height {
      lines.push(Line::new("", ""));
    }
    for detail in details {
      lines.push(Line::new(detail, ""));
    }
    while lines.len() < 2 + body_height {
      lines.push(Line::new("", ""));
    }
  }
  lines.push(Line::new(status_line(state), "\x1b[1m"));
  if let Flow::Review(targets) = &state.flow {
    lines.push(Line::new(review_scope(targets), "\x1b[33m"));
  } else {
    let errors: Vec<&str> = [&state.managed_load, &state.listener_load]
      .iter()
      .filter_map(|load| match load {
        Load::Failed(error) => Some(error.as_str()),
        _ => None,
      })
      .chain(state.listener_note.as_deref())
      .collect();
    let note = if errors.is_empty() {
      if width < 48 {
        "j/k move | [] more | c clear".to_string()
      } else {
        "j/k select | [/] details | c clear marks".to_string()
      }
    } else {
      errors.join(" | ")
    };
    lines.push(Line::new(note, "\x1b[33m"));
  }
  lines.push(Line::new(action_hints(state, width), "\x1b[2m"));
  if lines.len() > height {
    // Tiny terminals still show the action/status region rather than overflow.
    let remove = lines.len() - height;
    lines.drain(0..remove);
  }
  for line in &mut lines {
    line.text = fit(&line.text, width);
  }
  lines
}

fn render(stdout: &mut dyn Write, state: &mut State) -> std::io::Result<()> {
  let (width, height) = terminal::size();
  // Leave the last column unused to avoid automatic wrapping on small terminals.
  let lines = frame_lines(state, width.saturating_sub(1), height);
  let mut frame = String::from("\x1b[H");
  for (index, line) in lines.iter().enumerate() {
    if index > 0 {
      frame.push_str("\r\n");
    }
    frame.push_str("\x1b[2K");
    frame.push_str(line.style);
    frame.push_str(&line.text);
    frame.push_str("\x1b[0m");
  }
  frame.push_str("\x1b[J");
  stdout.write_all(frame.as_bytes())?;
  stdout.flush()
}

fn print_table(stdout: &mut dyn Write, state: &State) -> Result<(), String> {
  let mut lines = vec!["PORTHMEUS / Managed sessions".to_string()];
  match &state.managed_load {
    Load::Loading => lines.push("Loading managed sessions...".into()),
    Load::Failed(error) => lines.push(format!("Managed sessions unavailable: {error}")),
    Load::Ready => {
      lines.push(format!("{} managed sessions", state.managed.len()));
      lines.push("SESSION ID | EFFECT | URL | PROJECT | COMMAND ARGV".into());
      if state.managed.is_empty() {
        lines.push("No managed sessions.".into());
      }
      for row in &state.managed {
        let effect = if row.command.is_empty() {
          "unpublish attachment"
        } else {
          "stop server"
        };
        lines.push(format!(
          "{} | {effect} | {} | {} | {:?}",
          row.id,
          row.url(),
          row.directory,
          row.command,
        ));
        for route in &row.helpers {
          lines.push(format!("  helper :{} | {}", route.local_port, route.url));
        }
      }
    }
  }
  for line in lines {
    writeln!(stdout, "{}", safe_text(&line)).map_err(|error| error.to_string())?;
  }
  stdout.flush().map_err(|error| error.to_string())
}

mod terminal {
  /// Raw-mode alternate screen; restored on drop, including during panics.
  pub struct Raw {
    original: libc::termios,
  }

  pub fn is_tty() -> bool {
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 && libc::isatty(libc::STDOUT_FILENO) == 1 }
  }

  impl Raw {
    pub fn enter() -> Result<Self, String> {
      let mut original: libc::termios = unsafe { std::mem::zeroed() };
      if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut original) } != 0 {
        return Err(format!(
          "read terminal mode: {}",
          std::io::Error::last_os_error()
        ));
      }
      let mut raw = original;
      // Keep ISIG: Ctrl-C arrives as SIGINT and ends the loop cleanly.
      raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::IEXTEN);
      raw.c_iflag &= !(libc::IXON | libc::ICRNL);
      raw.c_cc[libc::VMIN] = 1;
      raw.c_cc[libc::VTIME] = 0;
      if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
        return Err(format!(
          "set terminal mode: {}",
          std::io::Error::last_os_error()
        ));
      }
      let terminal = Self { original };
      write_str("\x1b[?1049h\x1b[?25l")?;
      Ok(terminal)
    }
  }

  impl Drop for Raw {
    fn drop(&mut self) {
      let _ = write_str("\x1b[?25h\x1b[?1049l");
      unsafe {
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.original);
      }
    }
  }

  fn write_str(text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    stdout
      .write_all(text.as_bytes())
      .and_then(|()| stdout.flush())
      .map_err(|error| format!("write terminal: {error}"))
  }

  /// Columns and rows; 80x24 when the size cannot be read.
  pub fn size() -> (usize, usize) {
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0;
    if ok && size.ws_col > 0 && size.ws_row > 0 {
      (usize::from(size.ws_col), usize::from(size.ws_row))
    } else {
      (80, 24)
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::collections::BTreeSet;

  fn managed(id: &str, command: &[&str]) -> Managed {
    Managed {
      id: id.into(),
      directory: format!("/projects/{id}"),
      command: command.iter().map(|value| (*value).to_string()).collect(),
      primary: None,
      helpers: Vec::new(),
    }
  }

  fn identities(targets: &[Target]) -> Vec<String> {
    targets.iter().map(Target::identity).collect()
  }

  #[test]
  fn fragmented_terminal_sequences_decode_identically_for_every_partition() {
    let sequences: &[(&[u8], Key)] = &[
      (b"\x1b[A", Key::Up),
      (b"\x1b[B", Key::Down),
      (b"\x1bOH", Key::Home),
      (b"\x1bOF", Key::End),
      (b"\x1b[1~", Key::Home),
      (b"\x1b[4~", Key::End),
      (b"\x1b[3~", Key::Stop),
      (b"\x1b[1;5q", Key::Other),
    ];
    for &(sequence, expected) in sequences {
      for partition in 0..(1 << (sequence.len() - 1)) {
        let mut decoder = Decoder::default();
        let mut keys = Vec::new();
        let mut start = 0;
        for end in 1..=sequence.len() {
          if end == sequence.len() || partition & (1 << (end - 1)) != 0 {
            keys.extend(decoder.feed(&sequence[start..end]));
            start = end;
          }
        }
        assert_eq!(
          keys,
          [expected],
          "sequence {sequence:?}, partition {partition}"
        );
        assert!(!decoder.awaiting_escape());
      }
    }
    let mut decoder = Decoder::default();
    assert_eq!(
      decoder.feed(b"yqyx"),
      [Key::Yes, Key::Quit, Key::Yes, Key::Stop]
    );
    assert!(decoder.feed(b"\x1b").is_empty());
    assert_eq!(decoder.expire_escape(), Some(Key::Escape));
    assert!(decoder.feed(b"\x1b[").is_empty());
    assert_eq!(decoder.expire_escape(), None);
    assert_eq!(decoder.feed(b"A"), [Key::Up]);
    let mut overlong = b"\x1b[".to_vec();
    overlong.extend(std::iter::repeat(b'1').take(100));
    overlong.extend_from_slice(b"qyq");
    assert_eq!(decoder.feed(&overlong), [Key::Other, Key::Yes, Key::Quit]);
  }

  #[test]
  fn disappeared_mark_cannot_be_replaced_by_a_new_selected_identity() {
    let mut state = State::new();
    state.update_managed(Ok(vec![managed("old", &["serve"])]));
    state.handle(Key::Mark);
    state.update_managed(Ok(vec![managed("new", &["serve"])]));
    state.handle(Key::Stop);
    let Flow::Review(targets) = &state.flow else {
      panic!("review missing")
    };
    assert_eq!(identities(targets), ["old"]);
  }

  #[test]
  fn marks_and_selection_follow_identity_through_every_small_reorder() {
    let permutations = [
      ["a", "b", "c"],
      ["a", "c", "b"],
      ["b", "a", "c"],
      ["b", "c", "a"],
      ["c", "a", "b"],
      ["c", "b", "a"],
    ];
    for mask in 0..8 {
      for order in permutations {
        let rows: Vec<Managed> = order.iter().map(|id| managed(id, &["serve"])).collect();
        let marks: BTreeMap<String, Managed> = ["a", "b", "c"]
          .iter()
          .enumerate()
          .filter(|(index, _)| mask & (1 << index) != 0)
          .map(|(_, id)| ((*id).into(), managed(id, &["serve"])))
          .collect();
        let selected = preserve_selection(Some("b"), rows.iter().map(|row| row.id.as_str()));
        assert_eq!(selected.as_deref(), Some("b"));
        let planned: BTreeSet<String> =
          identities(&plan_managed(&rows, &marks, selected.as_deref()))
            .into_iter()
            .collect();
        let expected = if marks.is_empty() {
          BTreeSet::from(["b".into()])
        } else {
          marks.into_keys().collect()
        };
        assert_eq!(planned, expected, "mask {mask}, order {order:?}");
      }
    }
  }

  #[test]
  fn review_freezes_ids_and_effects_before_new_or_restarted_sessions_arrive() {
    let mut state = State::new();
    state.update_managed(Ok(vec![managed("old", &["serve"]), managed("attach", &[])]));
    state.handle(Key::All);
    state.handle(Key::Stop);
    state.update_managed(Ok(vec![
      managed("restart", &["serve"]),
      managed("new", &["serve"]),
    ]));
    state.handle(Key::Yes);
    let Flow::Running(batch) = &state.flow else {
      panic!("confirmed batch missing")
    };
    assert_eq!(identities(&batch.targets), ["attach", "old"]);
    assert_eq!(
      review_scope(&batch.targets),
      "Stop 1 servers; unpublish 1 attachments."
    );
  }

  #[test]
  fn cancellation_and_idle_yes_never_produce_a_stop_plan() {
    let cancel_keys = [
      Key::Escape,
      Key::Quit,
      Key::Up,
      Key::Down,
      Key::Home,
      Key::End,
      Key::Refresh,
      Key::Stop,
      Key::Mark,
      Key::All,
      Key::Clear,
      Key::Dismiss,
      Key::Tab,
      Key::Other,
    ];
    for key in cancel_keys {
      let mut state = State::new();
      state.update_managed(Ok(vec![managed("a", &["serve"])]));
      state.handle(Key::All);
      state.handle(Key::Stop);
      assert_eq!(state.handle(key), Action::None);
      assert!(matches!(state.flow, Flow::Idle));
      state.handle(Key::Yes);
      assert!(matches!(state.flow, Flow::Idle));
      assert_eq!(state.message, "Cancelled. No stop requested.");
    }
  }

  #[test]
  fn partial_failures_keep_failed_ids_and_do_not_finish_before_other_outcomes() {
    let mut state = State::new();
    state.update_managed(Ok(vec![managed("a", &["serve"]), managed("b", &[])]));
    state.handle(Key::All);
    state.handle(Key::Stop);
    state.handle(Key::Yes);
    assert_eq!(state.handle(Key::Quit), Action::None);
    assert!(!state.complete(Outcome {
      index: 0,
      result: Err("deadline".into()),
    }));
    assert!(matches!(state.flow, Flow::Running(_)));
    assert!(state.complete(Outcome {
      index: 1,
      result: Ok("unpublished".into()),
    }));
    assert_eq!(
      state.marks.keys().map(String::as_str).collect::<Vec<_>>(),
      ["a"]
    );
    let Flow::Finished { outcomes, .. } = &state.flow else {
      panic!("results missing")
    };
    assert_eq!(
      outcome_summary(outcomes),
      "Completed: 1 succeeded; 1 failed."
    );
    assert!(detail_lines(&state)
      .iter()
      .any(|line| line == "FAILED a: deadline"));
  }

  #[test]
  fn all_listener_view_cannot_expand_managed_marks_into_a_batch() {
    let mut state = State::new();
    state.update_managed(Ok(vec![managed("a", &["serve"])]));
    state.handle(Key::All);
    state.handle(Key::Tab);
    state.update_listeners(Ok(Some(ListenerSnapshot {
      rows: vec![external_listener()],
      route_error: None,
    })));
    state.handle(Key::All);
    state.handle(Key::Stop);
    let Flow::Review(targets) = &state.flow else {
      panic!("manual review missing")
    };
    assert!(matches!(
      targets.as_slice(),
      [Target::Listener(_, Signal::Terminate)]
    ));
    assert_eq!(
      state.marks.keys().map(String::as_str).collect::<Vec<_>>(),
      ["a"]
    );
  }

  fn external_listener() -> ListenerRow {
    ListenerRow {
      process: ProcessInfo {
        pid: 88,
        ppid: 10,
        pgid: 88,
        name: "external".into(),
        command: "external serve".into(),
      },
      directory: "/external".into(),
      endpoints: vec!["127.0.0.1:8080".into()],
      urls: Vec::new(),
      first_port: 8080,
      separate_group: true,
    }
  }

  #[test]
  fn failed_manual_signal_does_not_authorize_force_kill() {
    let mut state = State::new();
    state.view = View::Listeners;
    state.update_listeners(Ok(Some(ListenerSnapshot {
      rows: vec![external_listener()],
      route_error: Some("Tailscale URLs unavailable".into()),
    })));
    state.handle(Key::Stop);
    state.handle(Key::Yes);
    state.complete(Outcome {
      index: 0,
      result: Err("permission denied".into()),
    });
    state.handle(Key::Stop);
    let Flow::Review(targets) = &state.flow else {
      panic!("manual retry missing")
    };
    assert!(matches!(
      targets.as_slice(),
      [Target::Listener(_, Signal::Terminate)]
    ));
    state.handle(Key::Yes);
    state.complete(Outcome {
      index: 0,
      result: Ok("sent SIGTERM".into()),
    });
    state.handle(Key::Stop);
    let Flow::Review(targets) = &state.flow else {
      panic!("force-kill review missing")
    };
    assert!(matches!(
      targets.as_slice(),
      [Target::Listener(_, Signal::Kill)]
    ));
  }

  #[test]
  fn successful_cached_listener_validation_recovers_review_without_clearing_other_errors() {
    let mut state = State::new();
    state.view = View::Listeners;
    state.update_listeners(Ok(Some(ListenerSnapshot {
      rows: vec![external_listener()],
      route_error: Some("Tailscale URLs unavailable".into()),
    })));
    state.update_managed(Err("untrusted managed endpoint".into()));
    state.update_listeners(Err("transient listener fingerprint failure".into()));
    state.handle(Key::Stop);
    assert!(matches!(state.flow, Flow::Idle));
    state.message = "Previous manual signal failed: permission denied".into();
    state.update_listeners(Ok(None));
    assert!(matches!(state.listener_load, Load::Ready));
    assert!(matches!(&state.managed_load, Load::Failed(error)
      if error == "untrusted managed endpoint"));
    assert_eq!(
      state.listener_note.as_deref(),
      Some("Tailscale URLs unavailable")
    );
    assert_eq!(
      state.message,
      "Previous manual signal failed: permission denied"
    );
    state.handle(Key::Stop);
    let Flow::Review(targets) = &state.flow else {
      panic!("manual review still disabled")
    };
    assert!(matches!(
      targets.as_slice(),
      [Target::Listener(row, Signal::Terminate)] if row.process.pid == 88
    ));
  }

  #[test]
  fn failed_refresh_is_not_empty_success_and_cannot_authorize_new_review() {
    let mut state = State::new();
    state.update_managed(Ok(vec![managed("a", &["serve"])]));
    state.update_managed(Err("untrusted control endpoint".into()));
    state.handle(Key::Stop);
    assert!(matches!(state.flow, Flow::Idle));
    let mut output = Vec::new();
    print_table(&mut output, &state).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("Managed sessions unavailable: untrusted control endpoint"));
    assert!(!text.contains("No managed sessions."));
  }

  #[test]
  fn narrow_frames_bound_columns_and_escape_untrusted_terminal_instructions() {
    let mut state = State::new();
    let mut row = managed("a", &["serve", "\x1b[2J\r\n\x07\u{009b}31m"]);
    row.directory = "/projects/世界\u{202e}evil".into();
    state.update_managed(Ok(vec![row]));
    state.message = "failure\x1b]52;c;secret\x07".into();
    for width in 0..130 {
      for height in [1, 2, 4, 8, 24] {
        let lines = frame_lines(&mut state, width, height);
        assert!(lines.len() <= height);
        for line in lines {
          assert!(UnicodeWidthStr::width(line.text.as_str()) <= width);
          assert!(!line.text.chars().any(char::is_control));
          assert!(!line.text.contains('\u{202e}'));
        }
      }
    }
    let mut output = Vec::new();
    print_table(&mut output, &state).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(!text.contains('\x1b'));
    assert!(!text.contains('\u{009b}'));
    assert!(text.contains("\\u{202e}"));
  }

  #[test]
  fn emoji_presentation_width_is_respected_without_splitting_graphemes() {
    assert_eq!(fit("❤️", 1), "~");
    assert_eq!(fit("❤️", 2), "❤️");
    assert_eq!(wrapped("❤️", 1), ["?"]);
    assert_eq!(wrapped("❤️", 2), ["❤️"]);
    assert_eq!(
      wrapped("a❤️👩\u{200d}💻e\u{301}", 2),
      ["a", "❤️", "👩\u{200d}💻", "e\u{301}",]
    );
    assert_eq!(fit("e\u{301}", 1), "e\u{301}");
  }

  #[test]
  fn invisible_or_oversized_clusters_cannot_overrun_a_line_byte_budget() {
    let oversized = format!("a{}", "\u{301}".repeat(MAX_CLUSTER_BYTES));
    assert_eq!(fit(&oversized, 1), "?");
    assert_eq!(wrapped(&oversized, 1), ["?"]);
    assert_eq!(fit("\u{301}\u{301}", 1), "?");
    let invisible = "\u{200b}".repeat(MAX_CLUSTER_BYTES * 4);
    assert_eq!(fit(&invisible, 4), "???~");
    for line in wrapped(&invisible, 4) {
      assert!(line.len() <= 4 * MAX_CLUSTER_BYTES);
      assert!(UnicodeWidthStr::width(line.as_str()) <= 4);
      assert!(!line.contains('\u{200b}'));
    }
  }

  #[test]
  fn wide_characters_and_combining_sequences_stay_inside_visible_bounds() {
    for text in [
      "世界abc",
      "a\u{301}bc",
      "👩\u{200d}💻 hello",
      "\u{17d8}xyz",
      "❤️ next",
      "1\u{fe0f}\u{20e3}",
      "🇺🇸!",
    ] {
      for width in 0..12 {
        assert!(UnicodeWidthStr::width(fit(text, width).as_str()) <= width);
        for line in wrapped(text, width.max(1)) {
          assert!(UnicodeWidthStr::width(line.as_str()) <= width.max(1));
        }
      }
    }
  }
}
