use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::PathBuf;
use std::time::Duration;

/// Loopback HTTP target for the bridge. The address is pre-validated:
/// http scheme, no credentials, no path/query/fragment, loopback host only.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TargetUrl {
  pub host: String,
  pub port: u16,
}

impl TargetUrl {
  /// Canonical http URL for this target, used for display and proxy Host.
  pub fn url(&self) -> String {
    format!("http://{}:{}", self.host, self.port)
  }
}

#[derive(Debug)]
pub struct Config {
  pub command: Vec<String>,
  pub port: u16,
  pub tailscale_cli: Option<String>,
  /// Explicit publication authority, independent of the status/config read transport.
  pub publisher: Option<PathBuf>,
  pub target: Option<TargetUrl>,
  pub version: bool,
  pub timeout: Duration,
  /// Time since the last authorized HTTP request; zero disables expiry.
  pub idle_timeout: Duration,
  /// Ports discovery never selects: helper servers a plugin starts (an MCP
  /// endpoint, an inspector) answer `GET /` too, and the app must win.
  pub ignore: Vec<u16>,
}

#[derive(Debug)]
pub enum ParseOutcome {
  Config(Config),
  Dashboard,
  /// The HTTPS URLs Tailscale Serve forwards to loopback ports, optionally
  /// only the one for a local port.
  Urls(Option<u16>),
  Version(String),
  Help,
}

/// Top-level machine commands stay separate from the foreground runner's grammar.
#[derive(Debug)]
pub enum Entry {
  Foreground,
  Help,
  Skill,
  List {
    json: bool,
    port: Option<u16>,
  },
  Start {
    config: Config,
    args: Vec<String>,
    json: bool,
  },
  Stop {
    id: String,
    json: bool,
  },
}

#[derive(Debug)]
pub struct EntryError {
  pub json: bool,
  pub message: String,
}

/// Parse machine options only before the child command; its argv is never rewritten.
pub fn parse_entry(args: &[String]) -> Result<Entry, EntryError> {
  let Some(command) = args.first().map(String::as_str) else {
    return Ok(Entry::Foreground);
  };
  if command == "skill" {
    return if args.len() == 1 {
      Ok(Entry::Skill)
    } else {
      Err(EntryError {
        json: false,
        message: "skill takes no arguments".into(),
      })
    };
  }
  if !matches!(command, "list" | "start" | "stop" | "url") {
    return Ok(Entry::Foreground);
  }
  if command == "start" {
    let mut start = StartOptions::default();
    let outcome = parse_runner(&args[1..], Some(&mut start)).map_err(|message| EntryError {
      json: start.json,
      message,
    })?;
    return match outcome {
      ParseOutcome::Config(config) => Ok(Entry::Start {
        config,
        args: start.args,
        json: start.json,
      }),
      ParseOutcome::Help => Ok(Entry::Help),
      ParseOutcome::Version(_) | ParseOutcome::Dashboard | ParseOutcome::Urls(_) => {
        Err(EntryError {
          json: start.json,
          message: "start requires a command or --target".into(),
        })
      }
    };
  }
  let json = args[1..].iter().any(|argument| argument == "--json");
  let parsed = (|| -> Result<Entry, String> {
    let mut positional = Vec::new();
    for argument in &args[1..] {
      match argument.as_str() {
        "--json" => {}
        "--help" | "-h" => return Ok(Entry::Help),
        argument if argument.starts_with('-') => return Err(format!("unknown option: {argument}")),
        _ => positional.push(argument),
      }
    }
    match command {
      "list" if positional.is_empty() => Ok(Entry::List { json, port: None }),
      "url" if positional.len() <= 1 => {
        let port = positional
          .first()
          .map(|port| parse_port(port))
          .transpose()?;
        if json {
          Ok(Entry::List { json, port })
        } else {
          Ok(Entry::Foreground)
        }
      }
      "stop" if positional.len() == 1 => Ok(Entry::Stop {
        id: positional[0].clone(),
        json,
      }),
      _ => Err(format!(
        "invalid arguments for {command}; run porthmeus --help"
      )),
    }
  })();
  parsed.map_err(|message| EntryError { json, message })
}

enum Step {
  End,
  Terminator,
  Flag(String, String),
}

/// Flags that default to true and may appear without a value.
const BOOLEAN_FLAGS: [&str; 4] = ["version", "help", "h", "json"];

struct FlagParser<'a> {
  args: &'a [String],
  index: usize,
}

impl<'a> FlagParser<'a> {
  fn new(args: &'a [String]) -> Self {
    Self { args, index: 0 }
  }

  /// Returns End at end of input, Terminator for "--", or the next flag.
  fn next(&mut self) -> Result<Step, String> {
    if self.index >= self.args.len() {
      return Ok(Step::End);
    }
    let item = &self.args[self.index];
    if item == "--" {
      self.index += 1;
      return Ok(Step::Terminator);
    }
    if !item.starts_with('-') || item == "-" {
      return Ok(Step::End);
    }
    let name = item.trim_start_matches('-');
    if name.is_empty() {
      return Err(format!("bad flag syntax: {item}"));
    }
    let bare_name = name.to_string();
    if let Some(eq) = name.find('=') {
      let (key, value) = name.split_at(eq);
      if key.is_empty() {
        return Err(format!("bad flag syntax: {item}"));
      }
      self.index += 1;
      return Ok(Step::Flag(key.to_string(), value[1..].to_string()));
    }
    self.index += 1;
    if BOOLEAN_FLAGS.contains(&bare_name.as_str()) {
      // Boolean flags default to true; an explicit =value form is handled above.
      return Ok(Step::Flag(bare_name, "true".to_string()));
    }
    if self.index >= self.args.len() {
      return Err(format!("flag needs an argument: -{name}"));
    }
    let value = self.args[self.index].clone();
    self.index += 1;
    Ok(Step::Flag(bare_name, value))
  }

  fn remaining(&self) -> Vec<String> {
    self.args[self.index..].to_vec()
  }
}

fn parse_duration(text: &str) -> Result<Duration, String> {
  let units: &[(&str, u64)] = &[
    ("ns", 0),
    ("us", 0),
    ("µs", 0),
    ("ms", 0),
    ("s", 1_000_000_000),
    ("m", 60_000_000_000),
    ("h", 3_600_000_000_000),
  ];
  let unit_start = text
    .find(|character: char| !(character.is_ascii_digit() || character == '.'))
    .unwrap_or(text.len());
  let (number, unit) = text.split_at(unit_start);
  if number.is_empty() || unit.is_empty() {
    return Err(format!("invalid duration {text:?}"));
  }
  let value: f64 = number
    .parse()
    .map_err(|_| format!("invalid duration {text:?}"))?;
  let multiplier = units
    .iter()
    .find(|(name, _)| *name == unit)
    .map(|(_, multiplier)| *multiplier)
    .ok_or_else(|| format!("unknown unit {unit:?} in duration {text:?}"))?;
  if multiplier == 0 {
    return Err(format!("sub-second durations are not supported: {text:?}"));
  }
  let nanos = value * (multiplier as f64);
  if !(nanos.is_finite()) || nanos < 0.0 || nanos > (u64::MAX as f64) {
    return Err(format!("duration {text:?} out of range"));
  }
  Ok(Duration::from_nanos(nanos as u64))
}

fn parse_target(value: &str) -> Result<TargetUrl, String> {
  let rejected = || {
    "target must be a loopback HTTP URL without credentials, path, query, or fragment".to_string()
  };
  let rest = value.strip_prefix("http://").ok_or_else(rejected)?;
  let authority = match rest.find(['/', '?', '#']) {
    Some(index) => &rest[..index],
    None => rest,
  };
  let path = &rest[authority.len()..];
  if path.starts_with('/') && path != "/" {
    return Err(rejected());
  }
  if path.starts_with('?') || path.starts_with('#') {
    return Err(rejected());
  }
  if authority.is_empty() || authority.contains('@') {
    return Err(rejected());
  }
  // An IPv6 host keeps its brackets: the stored host is spliced into a URL
  // and into a `host:port` authority, and both need them.
  let (host_text, port) = if let Some(inner) = authority.strip_prefix('[') {
    let close = inner
      .find(']')
      .ok_or_else(|| format!("invalid IPv6 address in {value:?}"))?;
    let after = &inner[close + 1..];
    let port_text = after.strip_prefix(':').ok_or_else(rejected)?;
    (&authority[..close + 2], Some(port_text))
  } else if let Some(colon) = authority.rfind(':') {
    (&authority[..colon], Some(&authority[colon + 1..]))
  } else {
    (authority, None)
  };
  let port = match port {
    None => 80,
    Some("0") => return Err("target port cannot be zero".to_string()),
    Some(text) => text
      .parse::<u16>()
      .map_err(|_| format!("invalid port in {value:?}"))?,
  };
  let host = host_text
    .strip_suffix('.')
    .unwrap_or(host_text)
    .to_ascii_lowercase();
  if !is_loopback_host(&host) {
    return Err(rejected());
  }
  Ok(TargetUrl { host, port })
}

fn is_loopback_host(host: &str) -> bool {
  if host == "localhost" {
    return true;
  }
  if let Some(inner) = host
    .strip_prefix('[')
    .and_then(|rest| rest.strip_suffix(']'))
  {
    return inner
      .parse::<std::net::IpAddr>()
      .map(|ip| ip.is_loopback())
      .unwrap_or(false);
  }
  host
    .parse::<std::net::IpAddr>()
    .map(|ip| ip.is_loopback())
    .unwrap_or(false)
}

pub fn parse_config(args: &[String]) -> Result<ParseOutcome, String> {
  if args.first().map(String::as_str) == Some("url") {
    return match args.get(1) {
      None => Ok(ParseOutcome::Urls(None)),
      Some(port) => Ok(ParseOutcome::Urls(Some(parse_port(port)?))),
    };
  }
  // `porthmeus -- dashboard` still runs a program named dashboard.
  if args.first().map(String::as_str) == Some("dashboard") {
    if args.len() > 1 {
      return Err("dashboard takes no arguments".to_string());
    }
    return Ok(ParseOutcome::Dashboard);
  }
  parse_runner(args, None)
}

#[derive(Default)]
struct StartOptions {
  json: bool,
  args: Vec<String>,
}

fn parse_runner(
  args: &[String],
  mut start: Option<&mut StartOptions>,
) -> Result<ParseOutcome, String> {
  let mut https_port: Option<u16> = None;
  let mut tailscale_cli: Option<String> = None;
  let mut target: Option<TargetUrl> = None;
  let mut version = false;
  let mut timeout = Duration::from_secs(30);
  let mut idle_timeout = Duration::from_secs(30 * 60);
  let mut ignore = Vec::new();
  let mut help = false;
  let mut parser = FlagParser::new(args);
  loop {
    let before = parser.index;
    match parser.next()? {
      Step::End => break,
      Step::Terminator => {
        if let Some(start) = start.as_mut() {
          start.args.push("--".into());
        }
        break;
      }
      Step::Flag(name, value) => match name.as_str() {
        "json" => {
          let Some(start) = start.as_mut() else {
            return Err("flag provided but not defined: -json".into());
          };
          start.json = parse_flag_value(&value, &name)?;
          continue;
        }
        "https" => https_port = Some(parse_port(&value)?),
        "tailscale-cli" => tailscale_cli = Some(value),
        "target" => target = Some(parse_target(&value)?),
        "ignore" => ignore.extend(parse_ports(&value)?),
        "timeout" => {
          timeout = parse_duration(&value)?;
          if timeout.is_zero() {
            return Err("timeout must be positive".to_string());
          }
        }
        "idle-timeout" => {
          idle_timeout = if value == "0" {
            Duration::ZERO
          } else {
            let duration = parse_duration(&value)?;
            if duration.is_zero() {
              return Err("idle-timeout must be positive, or 0 to disable".to_string());
            }
            duration
          };
        }
        "version" => version = parse_flag_value(&value, &name)?,
        "help" | "h" => help = true,
        _ => return Err(format!("flag provided but not defined: -{name}")),
      },
    }
    if let Some(start) = start.as_mut() {
      start.args.extend_from_slice(&args[before..parser.index]);
    }
  }
  ignore.extend(parse_ports(
    &std::env::var("PORTHMEUS_IGNORE").unwrap_or_default(),
  )?);
  if help {
    return Ok(ParseOutcome::Help);
  }
  let command = parser.remaining();
  if let Some(start) = start {
    start.args.extend_from_slice(&command);
  }
  if version {
    return Ok(ParseOutcome::Version(env!("CARGO_PKG_VERSION").to_string()));
  }
  if command.is_empty() && target.is_none() {
    return Err("provide a command or --target".to_string());
  }
  ignore.sort_unstable();
  ignore.dedup();
  Ok(ParseOutcome::Config(Config {
    command,
    port: https_port.unwrap_or(0),
    tailscale_cli,
    publisher: parse_publisher(std::env::var_os("PORTHMEUS_PUBLISHER"))?,
    target,
    version: false,
    timeout,
    idle_timeout,
    ignore,
  }))
}

fn parse_publisher(value: Option<OsString>) -> Result<Option<PathBuf>, String> {
  let Some(value) = value else {
    return Ok(None);
  };
  let path = PathBuf::from(value);
  if !path.is_absolute() {
    return Err("PORTHMEUS_PUBLISHER must name an absolute executable path".into());
  }
  Ok(Some(path))
}

fn parse_port(value: &str) -> Result<u16, String> {
  let parsed: u32 = value
    .parse()
    .map_err(|_| "HTTPS port must be between 1 and 65535".to_string())?;
  u16::try_from(parsed).map_err(|_| "HTTPS port must be between 1 and 65535".to_string())
}

/// Ports from a comma-separated list, as `-ignore 4774,9229` and the
/// `PORTHMEUS_IGNORE` environment variable both spell it.
fn parse_ports(value: &str) -> Result<Vec<u16>, String> {
  value
    .split(',')
    .map(str::trim)
    .filter(|port| !port.is_empty())
    .map(|port| {
      port
        .parse::<u16>()
        .map_err(|_| format!("invalid ignored port {port:?}"))
    })
    .collect()
}

fn parse_flag_value(value: &str, name: &str) -> Result<bool, String> {
  match value {
    "true" | "1" => Ok(true),
    "false" | "0" => Ok(false),
    _ => Err(format!("invalid boolean value for -{name}: {value:?}")),
  }
}

pub fn usage_text() -> String {
  let mut text = String::from("Usage: porthmeus [options] command [args ...]\n");
  text.push_str("       porthmeus url [port] [--json]\n");
  text.push_str("       porthmeus list [--json]\n");
  text.push_str("       porthmeus start [--json] [options] command [args ...]\n");
  text.push_str("       porthmeus stop <session-id> [--json]\n");
  text.push_str(
    "       porthmeus skill\n    \tprint version-matched instructions for coding agents\n",
  );
  text
    .push_str("    \tstart waits for readiness, detaches safely, and reuses matching cwd + argv\n");
  text
    .push_str("    \tlist/url JSON: schema_version 1, owned reachable sessions and their routes\n");
  text.push_str("    \tJSON errors: usage=2, missing session=3, timeout=4, other failure=1\n");
  text.push_str("    \tprint the HTTPS URLs running Porthmeus sessions published\n");
  text.push_str("       porthmeus dashboard\n");
  text.push_str("    \tmanaged sessions by default; Tab inspects all listeners (never batched)\n");
  text.push_str("    \tSpace marks; a toggles all; x reviews; y confirms one frozen batch\n");
  text.push_str("    \tstop owned servers; unpublish attachments without stopping their servers\n");
  text.push_str("Options:\n");
  text.push_str("  -https int\n    \tHTTPS port of the app's route (default: its local port)\n");
  text.push_str("  -tailscale-cli string\n    \tpath to Tailscale CLI\n");
  text.push_str("  -version\n    \tprint version\n");
  text.push_str(
    "  -timeout duration\n    \tdiscovery budget, then a fresh publication budget \
     (default 30s each)\n",
  );
  text.push_str(
    "  -idle-timeout duration\n    \tstop after no authorized HTTP requests \
     (default 30m; 0 disables)\n",
  );
  text.push_str(
    "  -target string\n    \texplicit loopback HTTP URL instead of automatic discovery\n",
  );
  text.push_str(
    "  -ignore string\n    \tcomma-separated ports discovery never selects, \
     such as a plugin's\n    \thelper server; also read from PORTHMEUS_IGNORE\n",
  );
  text.push_str(
    "Publication:\n    \tPORTHMEUS_PUBLISHER selects an absolute publisher executable; \
     failure never falls back.\n    \tOptional privileged publication requires one-time \
     administrator setup; run p normally,\n    \tnot sudo p. See README Security and setup.\n",
  );
  text.push_str(
    "Examples:\n  p start --json vp dev\n  p list --json\n  p url 5173 --json\n  \
     p stop <session-id> --json\n",
  );
  text
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::os::unix::ffi::OsStringExt;

  #[test]
  fn absent_publisher_preserves_ordinary_publication() {
    assert_eq!(parse_publisher(None), Ok(None));
  }

  #[test]
  fn empty_publisher_cannot_disable_explicit_delegation() {
    assert!(parse_publisher(Some(OsString::new())).is_err());
  }

  #[test]
  fn relative_publisher_cannot_resolve_through_cwd_or_path() {
    for path in [
      "porthmeus-publish",
      "./porthmeus-publish",
      "../porthmeus-publish",
    ] {
      assert!(parse_publisher(Some(path.into())).is_err(), "{path}");
    }
  }

  #[test]
  fn absolute_non_utf8_publisher_preserves_executable_path_bytes() {
    let path = OsString::from_vec(b"/administrator/publish-\xff".to_vec());
    assert_eq!(
      parse_publisher(Some(path.clone())),
      Ok(Some(PathBuf::from(path)))
    );
  }
}
