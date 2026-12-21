use crate::cli::Config;
use crate::registry::Route;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Deserialize, Serialize)]
struct Record {
  identity: Vec<u8>,
  pid: u32,
  routes: Vec<Route>,
}

pub(crate) struct Identity {
  pub(crate) bytes: Vec<u8>,
  pub(crate) cwd: std::path::PathBuf,
}

impl Identity {
  pub(crate) fn new(config: &Config) -> Result<Self, String> {
    let cwd = std::env::current_dir()
      .and_then(std::fs::canonicalize)
      .map_err(|error| format!("resolve session directory: {error}"))?;
    // Commands are unique by exact argv and canonical cwd, regardless of
    // publication options. Target-only attachments also identify the route.
    let attachment = config.command.is_empty().then(|| {
      (
        config.target.as_ref().map(|target| target.url()),
        config.port,
      )
    });
    let bytes = serde_json::to_vec(&(cwd.as_os_str().as_bytes(), &config.command, attachment))
      .map_err(|error| format!("identify session: {error}"))?;
    Ok(Self { bytes, cwd })
  }

  pub(crate) fn key(&self) -> String {
    crate::control::state_key(&self.bytes)
  }

  pub(crate) fn owned(&self) -> Result<bool, String> {
    let directory = crate::control::private_directory("porthmeus-sessions")?;
    let file = match OpenOptions::new()
      .read(true)
      .write(true)
      .custom_flags(libc::O_NOFOLLOW)
      .open(directory.join(format!("{}.lock", self.key())))
    {
      Ok(file) => file,
      Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
      Err(error) => return Err(format!("open session lock: {error}")),
    };
    crate::control::check_private_file(&file)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
      return Ok(false);
    }
    let error = std::io::Error::last_os_error();
    if error.kind() == std::io::ErrorKind::WouldBlock {
      Ok(true)
    } else {
      Err(format!("inspect session lock: {error}"))
    }
  }
}

pub(crate) struct SessionLock {
  file: File,
  identity: Vec<u8>,
  control: crate::control::Owner,
}

pub(crate) enum Acquisition {
  Owned(SessionLock),
  Reuse(Vec<Route>),
}

impl SessionLock {
  pub(crate) fn acquire(config: &Config) -> Result<Acquisition, String> {
    let identity = Identity::new(config)?;
    if !config.command.is_empty() {
      let existing = crate::registry::existing_command(&config.command.join(" "), &identity.cwd);
      if !existing.is_empty() {
        return Ok(Acquisition::Reuse(existing));
      }
    }
    let directory = crate::control::private_directory("porthmeus-sessions")?;
    let mut file = OpenOptions::new()
      .read(true)
      .write(true)
      .create(true)
      .truncate(false)
      .mode(0o600)
      .custom_flags(libc::O_NOFOLLOW)
      .open(directory.join(format!("{}.lock", identity.key())))
      .map_err(|error| format!("open session lock: {error}"))?;
    crate::control::check_private_file(&file)?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
      let error = std::io::Error::last_os_error();
      if error.kind() != std::io::ErrorKind::WouldBlock {
        return Err(format!("lock session: {error}"));
      }
      let mut body = Vec::new();
      file
        .read_to_end(&mut body)
        .map_err(|error| error.to_string())?;
      if let Ok(record) = serde_json::from_slice::<Record>(&body) {
        if record.identity != identity.bytes {
          return Err("session lock identity collision; no command was started".to_string());
        }
        if crate::registry::process_alive(record.pid) && !record.routes.is_empty() {
          return Ok(Acquisition::Reuse(record.routes));
        }
      }
      return Err(
        "this command is already starting or stopping in this directory; wait for its \
         Porthmeus URL (or run `porthmeus url`) instead of starting another server"
          .to_string(),
      );
    }
    // Never unlink a lock: a waiter must not acquire an old inode while a
    // third launch locks a replacement. Empty files cost no running RAM.
    let control = crate::control::Owner::start(config, &identity)?;
    let session = Self {
      file,
      identity: identity.bytes,
      control,
    };
    session.publish(&[])?;
    Ok(Acquisition::Owned(session))
  }

  pub(crate) fn fd(&self) -> RawFd {
    self.file.as_raw_fd()
  }

  pub(crate) fn finish(&self, outcome: crate::runner::RunOutcome) -> Result<(), String> {
    self.control.finish(outcome)
  }

  pub(crate) fn publish(&self, routes: &[Route]) -> Result<(), String> {
    let record = Record {
      identity: self.identity.clone(),
      pid: std::process::id(),
      routes: routes.to_vec(),
    };
    let body = serde_json::to_vec(&record).map_err(|error| error.to_string())?;
    let mut file = &self.file;
    file.rewind().map_err(|error| error.to_string())?;
    file.set_len(0).map_err(|error| error.to_string())?;
    file
      .write_all(&body)
      .map_err(|error| format!("record session URLs: {error}"))?;
    self.control.publish(routes)
  }
}
