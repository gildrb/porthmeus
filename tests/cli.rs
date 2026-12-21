use porthmeus::cli::{parse_config, usage_text, ParseOutcome};

fn args(items: &[&str]) -> Vec<String> {
  items.iter().map(|item| item.to_string()).collect()
}

#[test]
fn parses_command_with_flags() {
  let outcome = parse_config(&args(&["-https", "9119", "vp", "dev"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  assert_eq!(config.port, 9119);
  assert_eq!(config.command, vec!["vp", "dev"]);
  assert!(config.target.is_none());
}

#[test]
fn parses_equals_form_and_auto_port() {
  let outcome = parse_config(&args(&["--https=8123", "bun", "run", "dev"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  assert_eq!(config.port, 8123);
  assert_eq!(config.command, vec!["bun", "run", "dev"]);
}

#[test]
fn bool_flags_work_bare() {
  let outcome = parse_config(&args(&["--version"])).expect("parses");
  assert!(matches!(outcome, ParseOutcome::Version(_)));
  let outcome = parse_config(&args(&["--version=false", "sh"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  assert_eq!(config.command, vec!["sh"]);
}

#[test]
fn double_dash_separates_command() {
  let outcome = parse_config(&args(&["--", "-weird", "arg"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  assert_eq!(config.command, vec!["-weird", "arg"]);
}

#[test]
fn rejects_missing_command_and_target() {
  let error = parse_config(&args(&[])).expect_err("empty args rejected");
  assert_eq!(error, "provide a command or --target");
}

#[test]
fn rejects_unknown_flag() {
  let error = parse_config(&args(&["-nope", "sh"])).expect_err("unknown flag rejected");
  assert_eq!(error, "flag provided but not defined: -nope");
}

#[test]
fn rejects_out_of_range_https_port() {
  let error = parse_config(&args(&["-https", "70000", "sh"])).expect_err("port rejected");
  assert!(error.contains("between 1 and 65535"));
}

#[test]
fn parses_duration_units() {
  let outcome = parse_config(&args(&["-timeout", "45s", "sh"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  assert_eq!(config.timeout, std::time::Duration::from_secs(45));
  let error = parse_config(&args(&["-timeout", "0s", "sh"])).expect_err("zero rejected");
  assert!(error.contains("positive"));
}

#[test]
fn target_accepts_loopback_urls() {
  for value in [
    "http://127.0.0.1:3000",
    "http://localhost:3000",
    "http://[::1]:3000",
    "http://127.0.0.1",
  ] {
    let outcome = parse_config(&args(&["-target", value])).expect(value);
    let ParseOutcome::Config(config) = outcome else {
      panic!("expected config for {value}");
    };
    assert!(config.target.is_some(), "{value}");
    assert!(config.command.is_empty(), "{value}");
  }
}

#[test]
fn target_rejects_non_loopback_and_decorations() {
  for value in [
    "http://example.com:3000",
    "https://127.0.0.1:3000",
    "http://user@127.0.0.1:3000",
    "http://127.0.0.1:3000/path",
    "http://127.0.0.1:3000?q=1",
    "http://127.0.0.1:0",
    "127.0.0.1:3000",
  ] {
    assert!(
      parse_config(&args(&["-target", value])).is_err(),
      "{value} should be rejected"
    );
  }
}

#[test]
fn prints_usage() {
  assert!(usage_text().starts_with("Usage: porthmeus [options] command [args ...]"));
}

#[test]
fn ignore_takes_a_comma_separated_port_list() {
  let outcome = parse_config(&args(&["-ignore", "4774,9229", "vp", "dev"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  assert_eq!(config.ignore, vec![4774, 9229]);
  let error = parse_config(&args(&["-ignore", "4774,nope", "vp", "dev"])).expect_err("rejected");
  assert!(error.contains("invalid ignored port"));
}

#[test]
fn ignore_list_is_sorted_and_deduplicated() {
  let outcome = parse_config(&args(&["-ignore", "9229,4774", "vp", "dev"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  assert_eq!(config.ignore, vec![4774, 9229]);
}

#[test]
fn ipv6_target_keeps_its_brackets() {
  let outcome = parse_config(&args(&["-target", "http://[::1]:5174"])).expect("parses");
  let ParseOutcome::Config(config) = outcome else {
    panic!("expected config");
  };
  let target = config.target.expect("target");
  assert_eq!(target.url(), "http://[::1]:5174");
}

#[test]
fn idle_timeout_defaults_to_thirty_minutes() {
  let ParseOutcome::Config(config) = parse_config(&args(&["sh"])).expect("config") else {
    panic!("expected config");
  };
  assert_eq!(config.idle_timeout, std::time::Duration::from_secs(30 * 60));
}

#[test]
fn idle_timeout_zero_disables_expiry() {
  let ParseOutcome::Config(config) =
    parse_config(&args(&["--idle-timeout", "0", "sh"])).expect("config")
  else {
    panic!("expected config");
  };
  assert!(config.idle_timeout.is_zero());
}

#[test]
fn idle_timeout_accepts_positive_durations() {
  for (value, seconds) in [("1s", 1), ("5m", 300), ("2h", 7200)] {
    let ParseOutcome::Config(config) =
      parse_config(&args(&["--idle-timeout", value, "sh"])).expect("config")
    else {
      panic!("expected config");
    };
    assert_eq!(config.idle_timeout, std::time::Duration::from_secs(seconds));
  }
}

#[test]
fn idle_timeout_rejects_invalid_values() {
  for value in ["", "-1s", "never", "1", "0s", "0.0m", "1ms", "1e100h"] {
    assert!(
      parse_config(&args(&["--idle-timeout", value, "sh"])).is_err(),
      "{value}"
    );
  }
}

#[test]
fn machine_start_preserves_exact_child_argv() {
  use porthmeus::cli::{parse_entry, Entry};
  let Entry::Start {
    config,
    args: forwarded,
    json,
  } = parse_entry(&args(&[
    "start",
    "--json",
    "--timeout",
    "2s",
    "--",
    "sh",
    "-c",
    "echo --json",
    "--json",
  ]))
  .expect("start syntax")
  else {
    panic!("expected detached start");
  };
  assert!(json);
  assert_eq!(config.command, args(&["sh", "-c", "echo --json", "--json"]));
  assert_eq!(
    forwarded,
    args(&["--timeout", "2s", "--", "sh", "-c", "echo --json", "--json"])
  );
}

#[test]
fn machine_lookup_accepts_json_on_either_side_of_port() {
  use porthmeus::cli::{parse_entry, Entry};
  for input in [
    args(&["url", "--json", "5173"]),
    args(&["url", "5173", "--json"]),
  ] {
    assert!(matches!(
      parse_entry(&input).expect("JSON lookup"),
      Entry::List {
        json: true,
        port: Some(5173)
      }
    ));
  }
  assert!(matches!(
    parse_entry(&args(&["url", "5173"])).expect("plain lookup"),
    Entry::Foreground
  ));
}

#[test]
fn machine_usage_errors_retain_output_format() {
  use porthmeus::cli::parse_entry;
  for input in [
    args(&["list", "--json", "extra"]),
    args(&["url", "--json", "not-a-port"]),
    args(&["stop", "--json"]),
    args(&["start", "--json", "--timeout", "0s", "sh"]),
  ] {
    assert!(
      parse_entry(&input)
        .expect_err("invalid machine syntax")
        .json
    );
  }
}

#[test]
fn bundled_skill_is_an_explicit_command() {
  use porthmeus::cli::{parse_entry, Entry};
  assert!(matches!(parse_entry(&args(&["skill"])), Ok(Entry::Skill)));
  assert!(parse_entry(&args(&["skill", "extra"])).is_err());
  assert!(usage_text().contains("porthmeus skill"));
}

#[test]
fn machine_child_json_flag_does_not_change_parent_output_format() {
  use porthmeus::cli::{parse_entry, Entry};
  let Entry::Start { config, json, .. } =
    parse_entry(&args(&["start", "--timeout", "2s", "sh", "--json"])).expect("start command")
  else {
    panic!("expected start");
  };
  assert!(!json);
  assert_eq!(config.command, args(&["sh", "--json"]));
}
