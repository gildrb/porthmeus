use crate::cli::TargetUrl;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::time::Duration;

const PROBE_TIMEOUT: Duration = Duration::from_millis(400);

/// A listening TCP socket and the process holding it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Listener {
  pub pid: u32,
  pub ip: std::net::IpAddr,
  pub port: u16,
}

/// Process metadata used by the dashboard.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcessInfo {
  pub pid: u32,
  pub ppid: u32,
  pub pgid: u32,
  pub name: String,
  pub command: String,
  pub argv: Vec<String>,
}

/// A process owned by the spawned child, with its parent.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OwnedProcess {
  pub pid: u32,
  pub ppid: u32,
}

/// A loopback address the owned processes listen on, and the process holding it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopbackListener {
  pub address: String,
  pub pid: u32,
}

/// Outcome of one discovery poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Discovery {
  Found(TargetUrl),
  /// Nothing selectable yet; lists listeners without a ready HTTP status.
  Pending(Vec<Probe>),
}

/// A loopback listener that answered `GET /` with bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Probe {
  pub address: String,
  /// HTTP status from the response line, if one could be parsed.
  pub status: Option<u16>,
}

impl Probe {
  fn ready(&self) -> bool {
    self
      .status
      .is_some_and(|status| (200..400).contains(&status))
  }
}

/// Formats probes as `address (status)` for error messages.
pub fn describe(probes: &[Probe]) -> String {
  probes
    .iter()
    .map(|probe| match probe.status {
      Some(status) => format!("{} ({status})", probe.address),
      None => format!("{} (no status)", probe.address),
    })
    .collect::<Vec<_>>()
    .join(", ")
}

/// Polls the child's owned process set for its loopback HTTP listener. Only
/// the listeners of the shallowest processes in the child's tree are probed:
/// a dev server's helpers run below it (workerd under Vite), and some of their
/// sockets are not HTTP, so a probe would corrupt their protocol or reach a
/// port that is not the site. The one listener answering 2xx or 3xx is
/// chosen. A listener answering anything else is not chosen here, even alone:
/// a helper on the same process (Node's inspector) can listen before the dev
/// server does. The runner takes a sole such listener at the deadline
/// (`target`). Returns Pending while nothing is selectable. Multiple ready
/// listeners are ambiguous; select explicitly with --target or --ignore.
pub fn discover_target(root_pid: u32, ignore: &[u16]) -> Result<Discovery, String> {
  discover_in(&owned_processes(root_pid), ignore)
}

/// Like `discover_target`, for a process Porthmeus adopted instead of spawning:
/// only its ppid descendants belong to it, never a shared process group's
/// unrelated members.
pub fn discover_existing(root_pid: u32, ignore: &[u16]) -> Result<Discovery, String> {
  discover_in(&descendant_processes(root_pid), ignore)
}

fn discover_in(owned: &[OwnedProcess], ignore: &[u16]) -> Result<Discovery, String> {
  if owned.is_empty() {
    return Ok(Discovery::Pending(Vec::new()));
  }
  let pids: Vec<u32> = owned.iter().map(|process| process.pid).collect();
  let listeners: Vec<LoopbackListener> = loopback_listeners(&pids)?
    .into_iter()
    .filter(|listener| !is_ignored(&listener.address, ignore))
    .collect();
  let probes = probe_listeners(shallowest(owned, listeners));
  select_target(probes)
}

fn select_target(probes: Vec<Probe>) -> Result<Discovery, String> {
  let mut ready = probes.iter().filter(|probe| probe.ready());
  match (ready.next(), ready.next()) {
    (None, _) => Ok(Discovery::Pending(probes)),
    (Some(chosen), None) => target(chosen).map(Discovery::Found),
    (Some(_), Some(_)) => Err(format!(
      "multiple ready child HTTP listeners found: {}; select one with --target \
       or exclude helpers with --ignore",
      describe(&probes)
    )),
  }
}

/// Whether the listener's port is on the ignore list. A plugin's helper
/// server (an MCP endpoint, an inspector) answers `GET /` too and can bind
/// before the app does, so the app's port is the one the list leaves behind.
fn is_ignored(address: &str, ignore: &[u16]) -> bool {
  match split_host_port(address) {
    Ok((_, port)) => u16::try_from(port).is_ok_and(|port| ignore.contains(&port)),
    Err(_) => false,
  }
}

/// The URL of a probed listener.
pub fn target(probe: &Probe) -> Result<TargetUrl, String> {
  let (host, port) = split_host_port(&probe.address)?;
  let port =
    u16::try_from(port).map_err(|_| format!("invalid listener port {:?}", probe.address))?;
  Ok(TargetUrl { host, port })
}

/// Every other loopback listener the child holds, one per port, sorted by
/// port: a dev server's helpers (a DevTools server, an MCP endpoint) are
/// published too, each on its own route. The ignore list selects the app and
/// does not hide what the dev server exposes.
pub fn other_targets(root_pid: u32, primary_port: u16) -> Vec<TargetUrl> {
  other_targets_in(&owned_processes(root_pid), primary_port)
}

/// Like `other_targets`, for an adopted external process: only its ppid
/// descendants, never unrelated members of its process group.
pub fn other_existing_targets(root_pid: u32, primary_port: u16) -> Vec<TargetUrl> {
  other_targets_in(&descendant_processes(root_pid), primary_port)
}

fn other_targets_in(owned: &[OwnedProcess], primary_port: u16) -> Vec<TargetUrl> {
  let pids: Vec<u32> = owned.iter().map(|process| process.pid).collect();
  let Ok(listeners) = loopback_listeners(&pids) else {
    return Vec::new();
  };
  let mut ports = std::collections::BTreeSet::new();
  let mut targets = Vec::new();
  for listener in listeners {
    let Ok((host, port)) = split_host_port(&listener.address) else {
      continue;
    };
    let Ok(port) = u16::try_from(port) else {
      continue;
    };
    if port == primary_port || !ports.insert(port) {
      continue;
    }
    targets.push(TargetUrl { host, port });
  }
  targets.sort_by_key(|target| target.port);
  targets
}

/// Addresses of the listeners whose processes have the fewest owned
/// ancestors. Depth counts owned ancestors, so it is defined for process
/// group members that are not descendants of the root.
fn shallowest(owned: &[OwnedProcess], listeners: Vec<LoopbackListener>) -> Vec<String> {
  let parents: HashMap<u32, u32> = owned
    .iter()
    .map(|process| (process.pid, process.ppid))
    .collect();
  let depth = |pid: u32| {
    let mut depth = 0usize;
    let mut current = pid;
    // Bounded by the owned set, so a pid reuse cycle cannot loop forever.
    while let Some(&parent) = parents.get(&current) {
      if parent == current || !parents.contains_key(&parent) || depth >= parents.len() {
        break;
      }
      depth += 1;
      current = parent;
    }
    depth
  };
  let depths: Vec<(usize, String)> = listeners
    .into_iter()
    .map(|listener| (depth(listener.pid), listener.address))
    .collect();
  let Some(minimum) = depths.iter().map(|(depth, _)| *depth).min() else {
    return Vec::new();
  };
  depths
    .into_iter()
    .filter(|(depth, _)| *depth == minimum)
    .map(|(_, address)| address)
    .collect()
}

fn basename(token: &str) -> &str {
  token.rsplit('/').next().unwrap_or(token)
}

/// Whether a process argv token names the requested program. Wrappers such as
/// Node expose `vp.js` or `vp-cli.js` for a requested `vp`; the suffix must
/// start at a `.` or `-` boundary after the program name.
fn program_matches(requested: &str, candidate: &str) -> bool {
  let requested = basename(requested);
  if requested.is_empty() {
    return false;
  }
  let candidate = basename(candidate);
  candidate == requested
    || candidate
      .strip_prefix(requested)
      .is_some_and(|rest| rest.starts_with('.') || rest.starts_with('-'))
}

/// Whether a process argv ends with the requested command. Leading wrapper
/// tokens (an interpreter, for example) are allowed; extra trailing arguments
/// are not.
fn command_matches(requested: &[String], argv: &[String]) -> bool {
  let Some(first) = requested.first() else {
    return false;
  };
  if argv.len() < requested.len() {
    return false;
  }
  let offset = argv.len() - requested.len();
  program_matches(first, &argv[offset]) && argv[offset + 1..] == requested[1..]
}

/// Processes that must never be adopted as the requested server: this process,
/// its ancestors, and its descendants. Siblings and cousins are not excluded.
fn excluded_pids(parents: &HashMap<u32, u32>, current_pid: u32) -> BTreeSet<u32> {
  let mut excluded = BTreeSet::new();
  excluded.insert(current_pid);
  let mut seen = BTreeSet::from([current_pid]);
  let mut current = current_pid;
  while let Some(&parent) = parents.get(&current) {
    if parent == current || !seen.insert(parent) {
      break;
    }
    excluded.insert(parent);
    current = parent;
  }
  let mut frontier = vec![current_pid];
  while let Some(pid) = frontier.pop() {
    for (&candidate, &ppid) in parents {
      if ppid == pid && excluded.insert(candidate) {
        frontier.push(candidate);
      }
    }
  }
  excluded
}

fn has_matched_ancestor(pid: u32, parents: &HashMap<u32, u32>, matched: &BTreeSet<u32>) -> bool {
  let mut current = pid;
  let mut seen = BTreeSet::from([pid]);
  while let Some(&parent) = parents.get(&current) {
    if parent == current || !seen.insert(parent) {
      break;
    }
    if matched.contains(&parent) {
      return true;
    }
    current = parent;
  }
  false
}

/// Selects the one already-running process that serves the requested command
/// in the canonical working directory. Matched children of a matched ancestor
/// collapse to that root; unrelated roots are ambiguous.
fn select_existing(
  processes: &[ProcessInfo],
  directories: &HashMap<u32, String>,
  cwd: &Path,
  requested: &[String],
  current_pid: u32,
) -> Result<Option<u32>, String> {
  if requested.is_empty() {
    return Ok(None);
  }
  let parents: HashMap<u32, u32> = processes
    .iter()
    .map(|process| (process.pid, process.ppid))
    .collect();
  let excluded = excluded_pids(&parents, current_pid);
  let mut matched = BTreeSet::new();
  for process in processes {
    if excluded.contains(&process.pid) || !command_matches(requested, &process.argv) {
      continue;
    }
    let Some(directory) = directories.get(&process.pid) else {
      continue;
    };
    let Ok(directory) = std::fs::canonicalize(directory) else {
      continue;
    };
    if directory == cwd {
      matched.insert(process.pid);
    }
  }
  let roots: Vec<u32> = matched
    .iter()
    .copied()
    .filter(|pid| !has_matched_ancestor(*pid, &parents, &matched))
    .collect();
  match roots.as_slice() {
    [] => Ok(None),
    [root] => Ok(Some(*root)),
    roots => Err(format!(
      "multiple matching servers are already running in {}: pids {}; stop the extras or \
       select one with --target",
      cwd.display(),
      roots
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ")
    )),
  }
}

/// Finds an already-running same-project server for `command` without owning
/// it. Returns its root PID, or an error when several unrelated matches exist.
pub fn existing_server(command: &[String], cwd: &Path) -> Result<Option<u32>, String> {
  if command.is_empty() {
    return Ok(None);
  }
  let processes = process_table();
  let candidates: Vec<u32> = processes
    .iter()
    .filter(|process| command_matches(command, &process.argv))
    .map(|process| process.pid)
    .collect();
  if candidates.is_empty() {
    return Ok(None);
  }
  let directories = working_directories(&candidates);
  select_existing(&processes, &directories, cwd, command, std::process::id())
}

/// The root and its ppid descendants, excluding process-group siblings.
fn descendant_processes(root_pid: u32) -> Vec<OwnedProcess> {
  let processes = process_table();
  let mut owned: BTreeMap<u32, u32> = BTreeMap::new();
  if let Some(root) = processes.iter().find(|process| process.pid == root_pid) {
    owned.insert(root.pid, root.ppid);
  }
  let mut visited = BTreeSet::from([root_pid]);
  let mut frontier = vec![root_pid];
  while let Some(pid) = frontier.pop() {
    for process in &processes {
      if process.ppid == pid && visited.insert(process.pid) {
        owned.insert(process.pid, process.ppid);
        frontier.push(process.pid);
      }
    }
  }
  owned
    .into_iter()
    .map(|(pid, ppid)| OwnedProcess { pid, ppid })
    .collect()
}

#[cfg(not(target_os = "linux"))]
pub fn required_tools_missing() -> Option<&'static str> {
  required_tools_missing_from(&std::env::var_os("PATH").unwrap_or_default())
}

#[cfg(target_os = "linux")]
pub fn required_tools_missing() -> Option<&'static str> {
  None
}

#[cfg(any(not(target_os = "linux"), test))]
fn required_tools_missing_from(path: &std::ffi::OsStr) -> Option<&'static str> {
  use std::os::unix::fs::PermissionsExt;

  ["ps", "lsof"].into_iter().find(|tool| {
    !std::env::split_paths(path).any(|directory| {
      std::fs::metadata(directory.join(tool))
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
    })
  })
}

fn probe_listeners(addresses: Vec<String>) -> Vec<Probe> {
  let mut responding: Vec<Probe> = addresses
    .into_iter()
    .filter_map(|address| probe(&address).map(|status| Probe { address, status }))
    .collect();
  responding.sort_by(|a, b| a.address.cmp(&b.address));
  responding
}

/// Sends `GET /` and reads the status line. None when the listener sent no
/// bytes; Some(None) when it sent bytes without a parsable HTTP status.
fn probe(address: &str) -> Option<Option<u16>> {
  let mut stream = TcpStream::connect_timeout(&parse_address(address), PROBE_TIMEOUT).ok()?;
  let _ = stream.set_read_timeout(Some(PROBE_TIMEOUT));
  let _ = stream.set_write_timeout(Some(PROBE_TIMEOUT));
  let request = format!("GET / HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
  stream.write_all(request.as_bytes()).ok()?;
  let mut head = [0u8; 64];
  let mut len = 0;
  while len < head.len() && !head[..len].contains(&b'\n') {
    match stream.read(&mut head[len..]) {
      Ok(0) | Err(_) => break,
      Ok(read) => len += read,
    }
  }
  if len == 0 {
    return None;
  }
  Some(parse_status(&head[..len]))
}

/// Parses the status code from an `HTTP/x.y NNN ...` response line.
fn parse_status(head: &[u8]) -> Option<u16> {
  let line = head.split(|&byte| byte == b'\n').next()?;
  let line = std::str::from_utf8(line).ok()?;
  let mut parts = line.split_ascii_whitespace();
  if !parts.next()?.starts_with("HTTP/") {
    return None;
  }
  let code = parts.next()?;
  if code.len() != 3 {
    return None;
  }
  code.parse().ok()
}

fn parse_address(address: &str) -> std::net::SocketAddr {
  use std::net::ToSocketAddrs;
  address
    .to_socket_addrs()
    .ok()
    .and_then(|mut addrs| addrs.next())
    .unwrap_or_else(|| "127.0.0.1:0".parse().expect("valid fallback address"))
}

/// Splits a listener address into host and port. An IPv6 host keeps its
/// brackets, so the target URL and the `host:port` the bridge dials stay
/// valid without a second formatting rule.
fn split_host_port(address: &str) -> Result<(String, u32), String> {
  let (host, port_text) = if let Some(inner) = address.strip_prefix('[') {
    let close = inner
      .find(']')
      .ok_or_else(|| format!("invalid listener address {address:?}"))?;
    let port_text = inner[close + 1..]
      .strip_prefix(':')
      .ok_or_else(|| format!("invalid listener address {address:?}"))?;
    (format!("[{}]", &inner[..close]), port_text)
  } else {
    let colon = address
      .rfind(':')
      .ok_or_else(|| format!("invalid listener address {address:?}"))?;
    (address[..colon].to_string(), &address[colon + 1..])
  };
  let port: u32 = port_text
    .parse()
    .map_err(|_| format!("invalid listener port {address:?}"))?;
  Ok((host, port))
}

#[cfg(target_os = "linux")]
pub use proc_scan::{
  all_listeners, listen_signature, loopback_listeners, owned_processes, process_table,
  working_directories,
};

#[cfg(target_os = "linux")]
mod proc_scan;

#[cfg(not(target_os = "linux"))]
pub use fallback_scan::{
  all_listeners, listen_signature, loopback_listeners, owned_processes, process_table,
  working_directories,
};

#[cfg(not(target_os = "linux"))]
mod fallback_scan;

#[cfg(test)]
mod tests {
  use super::*;
  use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

  struct ToolDirectory(std::path::PathBuf);

  impl ToolDirectory {
    fn new(label: &str) -> Self {
      let directory =
        std::env::temp_dir().join(format!("p-discovery-tools-{}-{label}", std::process::id()));
      std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
      Self(directory)
    }

    fn put(&self, name: &str, mode: u32) {
      let path = self.0.join(name);
      std::fs::write(&path, []).unwrap();
      std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
  }

  impl Drop for ToolDirectory {
    fn drop(&mut self) {
      std::fs::remove_dir_all(&self.0).unwrap();
    }
  }

  #[test]
  fn missing_tool_reports_ps_and_lsof_truthfully() {
    let tools = ToolDirectory::new("missing");
    tools.put("lsof", 0o700);
    assert_eq!(required_tools_missing_from(tools.0.as_os_str()), Some("ps"));
    tools.put("ps", 0o700);
    assert_eq!(required_tools_missing_from(tools.0.as_os_str()), None);
    std::fs::remove_file(tools.0.join("lsof")).unwrap();
    assert_eq!(
      required_tools_missing_from(tools.0.as_os_str()),
      Some("lsof")
    );
    tools.put("ps", 0o600);
    assert_eq!(required_tools_missing_from(tools.0.as_os_str()), Some("ps"));
  }

  #[test]
  fn unavailable_earlier_path_entries_do_not_hide_later_executables() {
    let first = ToolDirectory::new("first");
    let second = ToolDirectory::new("second");
    std::fs::create_dir(first.0.join("ps")).unwrap();
    first.put("lsof", 0o600);
    second.put("ps", 0o700);
    second.put("lsof", 0o700);
    let path = std::env::join_paths([&first.0, &second.0]).unwrap();
    assert_eq!(required_tools_missing_from(&path), None);
    std::fs::remove_file(second.0.join("ps")).unwrap();
    assert_eq!(required_tools_missing_from(&path), Some("ps"));
  }

  fn probe(port: u16, status: u16) -> Probe {
    Probe {
      address: format!("127.0.0.1:{port}"),
      status: Some(status),
    }
  }

  #[test]
  fn multiple_ready_listeners_are_ambiguous() {
    let error = select_target(vec![probe(3000, 200), probe(3001, 302)]).expect_err("ambiguous app");
    assert!(error.contains("--target"));
    assert!(error.contains("--ignore"));
  }

  #[test]
  fn ready_app_wins_over_inspector_error() {
    let result = select_target(vec![probe(3000, 200), probe(9229, 400)]).expect("one ready app");
    assert_eq!(
      result,
      Discovery::Found(TargetUrl {
        host: "127.0.0.1".to_string(),
        port: 3000
      })
    );
  }

  fn process(pid: u32, ppid: u32, argv: &[&str]) -> ProcessInfo {
    ProcessInfo {
      pid,
      ppid,
      pgid: pid,
      name: argv.first().copied().unwrap_or_default().to_string(),
      command: argv.join(" "),
      argv: argv.iter().map(|token| token.to_string()).collect(),
    }
  }

  fn cwd_fixture(label: &str) -> std::path::PathBuf {
    let directory =
      std::env::temp_dir().join(format!("p-discovery-cwd-{}-{label}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    directory.canonicalize().unwrap()
  }

  #[test]
  fn command_suffix_matching_accepts_wrappers_and_rejects_extra_args() {
    let requested =
      |tokens: &[&str]| -> Vec<String> { tokens.iter().map(|token| token.to_string()).collect() };
    let argv =
      |tokens: &[&str]| -> Vec<String> { tokens.iter().map(|token| token.to_string()).collect() };
    let vp_dev = requested(&["vp", "dev"]);
    assert!(command_matches(
      &vp_dev,
      &argv(&["node", "node_modules/.bin/vp", "dev"])
    ));
    assert!(command_matches(
      &vp_dev,
      &argv(&["node", "/usr/local/bin/vp.js", "dev"])
    ));
    assert!(command_matches(
      &vp_dev,
      &argv(&["node", "vp-cli.js", "dev"])
    ));
    assert!(command_matches(
      &requested(&["npm"]),
      &argv(&["node", "npm-cli.js"])
    ));
    assert!(command_matches(
      &requested(&["/project/vp", "dev"]),
      &argv(&["sh", "/project/vp", "dev"])
    ));
    assert!(!command_matches(
      &vp_dev,
      &argv(&["node", "vp.js", "dev", "--extra"])
    ));
    assert!(!command_matches(
      &vp_dev,
      &argv(&["node", "vp.js", "build"])
    ));
    assert!(!command_matches(
      &requested(&["vp"]),
      &argv(&["node", "vp.js", "dev"])
    ));
    assert!(!command_matches(&requested(&[]), &argv(&["vp"])));
    assert!(!command_matches(&requested(&["vp"]), &argv(&[])));
  }

  #[test]
  fn existing_server_selector_requires_canonical_cwd_and_unique_root() {
    let cwd = cwd_fixture("main");
    let other = cwd_fixture("other");
    let directories = |entries: &[(u32, &std::path::Path)]| -> HashMap<u32, String> {
      entries
        .iter()
        .map(|(pid, path)| (*pid, path.to_string_lossy().into_owned()))
        .collect()
    };
    let requested = vec!["vp".to_string(), "dev".to_string()];
    let matching = |pid: u32, ppid: u32| process(pid, ppid, &["node", "vp.js", "dev"]);

    let processes = vec![matching(100, 1)];
    assert_eq!(
      select_existing(
        &processes,
        &directories(&[(100, &other)]),
        &cwd,
        &requested,
        10
      ),
      Ok(None)
    );
    assert_eq!(
      select_existing(
        &processes,
        &directories(&[(100, &cwd)]),
        &cwd,
        &requested,
        10
      ),
      Ok(Some(100))
    );

    // Current process, ancestors and descendants are never adopted; a sibling
    // under the same ancestor is.
    let tree = vec![
      matching(5, 1),
      process(10, 5, &["porthmeus", "vp", "dev"]),
      matching(11, 5),
      matching(12, 10),
    ];
    let dirs = directories(&[(5, &cwd), (10, &cwd), (11, &cwd), (12, &cwd)]);
    assert_eq!(
      select_existing(&tree, &dirs, &cwd, &requested, 10),
      Ok(Some(11))
    );
    assert_eq!(
      select_existing(
        &tree
          .iter()
          .filter(|process| process.pid != 11)
          .cloned()
          .collect::<Vec<_>>(),
        &dirs,
        &cwd,
        &requested,
        10
      ),
      Ok(None)
    );

    // A matched ancestor and its matched descendants collapse to the root.
    let nested = vec![matching(20, 1), matching(21, 20), matching(22, 21)];
    let dirs = directories(&[(20, &cwd), (21, &cwd), (22, &cwd)]);
    assert_eq!(
      select_existing(&nested, &dirs, &cwd, &requested, 10),
      Ok(Some(20))
    );

    // Two unrelated roots are ambiguous and name both PIDs.
    let multiple = vec![matching(30, 1), matching(31, 1)];
    let dirs = directories(&[(30, &cwd), (31, &cwd)]);
    let error = select_existing(&multiple, &dirs, &cwd, &requested, 10).expect_err("ambiguous");
    assert!(error.contains("30") && error.contains("31"), "{error}");
    assert!(error.contains("--target"), "{error}");
    assert!(error.contains("stop"), "{error}");

    std::fs::remove_dir_all(cwd).unwrap();
    std::fs::remove_dir_all(other).unwrap();
  }

  #[test]
  fn ignored_helper_does_not_compete_with_app() {
    let probes = vec![probe(3000, 200), probe(3001, 200)]
      .into_iter()
      .filter(|probe| !is_ignored(&probe.address, &[3001]))
      .collect();
    assert_eq!(
      select_target(probes).expect("selected app"),
      Discovery::Found(TargetUrl {
        host: "127.0.0.1".to_string(),
        port: 3000
      })
    );
  }
}
