use crate::cli::Config;
use crate::registry::Route;
use serde::{Deserialize, Serialize};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};

#[derive(Deserialize, Serialize)]
struct Record {
    identity: Vec<u8>,
    pid: u32,
    routes: Vec<Route>,
}

pub(crate) struct SessionLock {
    file: File,
    identity: Vec<u8>,
}

pub(crate) enum Acquisition {
    Owned(SessionLock),
    Reuse(Vec<Route>),
}

impl SessionLock {
    pub(crate) fn acquire(config: &Config) -> Result<Acquisition, String> {
        let cwd = std::env::current_dir()
            .and_then(std::fs::canonicalize)
            .map_err(|error| format!("resolve session directory: {error}"))?;
        if !config.command.is_empty() {
            let existing = crate::registry::existing_command(&config.command.join(" "), &cwd);
            if !existing.is_empty() {
                return Ok(Acquisition::Reuse(existing));
            }
        }
        // A command has one owner regardless of requested publication options.
        // Attaching without a command instead identifies the target and route.
        let attachment = config.command.is_empty().then(|| {
            (
                config.target.as_ref().map(|target| target.url()),
                config.port,
            )
        });
        let identity =
            serde_json::to_vec(&(cwd.as_os_str().as_bytes(), &config.command, attachment))
                .map_err(|error| format!("identify session: {error}"))?;
        let hash = identity.iter().fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(*byte)).wrapping_mul(0x100000001b3)
        });
        let uid = unsafe { libc::geteuid() };
        let directory = std::env::var_os("XDG_RUNTIME_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir)
            .join(format!("porthmeus-sessions-{uid}"));
        match std::fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(format!("create session directory: {error}")),
        }
        let metadata = std::fs::symlink_metadata(&directory).map_err(|error| error.to_string())?;
        if !metadata.is_dir() || metadata.uid() != uid || metadata.mode() & 0o077 != 0 {
            return Err(format!(
                "session directory must be private and owned by this user: {}",
                directory.display()
            ));
        }
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(directory.join(format!("{hash:016x}.lock")))
            .map_err(|error| format!("open session lock: {error}"))?;
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::WouldBlock {
                return Err(format!("lock session: {error}"));
            }
            let mut body = Vec::new();
            file.read_to_end(&mut body)
                .map_err(|error| error.to_string())?;
            if let Ok(record) = serde_json::from_slice::<Record>(&body) {
                if record.identity != identity {
                    return Err(
                        "session lock identity collision; no command was started".to_string()
                    );
                }
                if crate::registry::process_alive(record.pid) && !record.routes.is_empty() {
                    return Ok(Acquisition::Reuse(record.routes));
                }
            }
            return Err("this command is already starting or stopping in this directory; wait for its Porthmeus URL (or run `porthmeus url`) instead of starting another server".to_string());
        }
        // Never unlink a lock: a waiter must not acquire an old inode while a
        // third launch locks a replacement. Empty files cost no running RAM.
        let session = Self { file, identity };
        session.publish(&[])?;
        Ok(Acquisition::Owned(session))
    }

    pub(crate) fn fd(&self) -> RawFd {
        self.file.as_raw_fd()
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
        file.write_all(&body)
            .map_err(|error| format!("record session URLs: {error}"))
    }
}
