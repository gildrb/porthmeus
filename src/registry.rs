//! The routes a running Porthmeus published, recorded so that another process
//! can answer "what is the URL for local port N?" — Tailscale Serve knows the
//! HTTPS port and the bridge port, never the dev server's port.
//!
//! One file per publishing process, named after its pid, in a per-user
//! directory. A file whose process is gone is stale: reading prunes it, so a
//! hard kill costs nothing but a line in the directory listing.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

const DIRECTORY: &str = "porthmeus";
const PREFIX: &str = "routes-";

/// One published route: the dev server's loopback port and the HTTPS URL that
/// reaches it.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct Route {
    pub local_port: u16,
    pub url: String,
}

#[derive(Deserialize, Serialize)]
struct Record {
    pid: u32,
    /// The dev command, so a reader can tell two sessions apart.
    command: String,
    routes: Vec<Route>,
    #[serde(default)]
    locked: bool,
}

/// Records this process's routes, replacing any left by an earlier run that
/// had the same pid.
pub fn write(command: &str, routes: &[Route]) -> Result<(), String> {
    let path = record_path(std::process::id());
    let directory = path.parent().ok_or("registry: no directory")?;
    std::fs::create_dir_all(directory)
        .map_err(|error| format!("record routes in {}: {error}", directory.display()))?;
    let record = Record {
        pid: std::process::id(),
        command: command.to_string(),
        routes: routes.to_vec(),
        locked: true,
    };
    let body = serde_json::to_string(&record).map_err(|error| format!("record routes: {error}"))?;
    std::fs::write(&path, body)
        .map_err(|error| format!("record routes in {}: {error}", path.display()))
}

/// Removes this process's record. A record left behind by a hard kill is
/// pruned by the next reader.
pub fn remove() {
    let _ = std::fs::remove_file(record_path(std::process::id()));
}

/// Compatibility with sessions launched before lifetime locks existed.
pub(crate) fn existing_command(command: &str, cwd: &std::path::Path) -> Vec<Route> {
    let Some(directory) = record_directory() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let records: Vec<Record> = entries
        .flatten()
        .filter_map(|entry| std::fs::read(entry.path()).ok())
        .filter_map(|body| serde_json::from_slice::<Record>(&body).ok())
        .filter(|record| {
            !record.locked
                && record.pid != std::process::id()
                && record.command == command
                && process_alive(record.pid)
        })
        .collect();
    let pids: Vec<u32> = records.iter().map(|record| record.pid).collect();
    let directories = crate::discovery::working_directories(&pids);
    records
        .into_iter()
        .filter(|record| {
            directories
                .get(&record.pid)
                .is_some_and(|path| std::fs::canonicalize(path).is_ok_and(|path| path == cwd))
        })
        .flat_map(|record| record.routes)
        .collect()
}

/// Every route a live Porthmeus published, sorted by local port.
pub fn live_routes() -> Vec<Route> {
    let Some(directory) = record_directory() else {
        return Vec::new();
    };
    let Ok(entries) = std::fs::read_dir(&directory) else {
        return Vec::new();
    };
    let mut routes = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let is_record = path
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with(PREFIX) && name.ends_with(".json"));
        if !is_record {
            continue;
        }
        let Ok(body) = std::fs::read_to_string(&path) else {
            continue;
        };
        let Ok(record) = serde_json::from_str::<Record>(&body) else {
            let _ = std::fs::remove_file(&path);
            continue;
        };
        if !process_alive(record.pid) {
            let _ = std::fs::remove_file(&path);
            continue;
        }
        routes.extend(record.routes);
    }
    routes.sort_by_key(|route| route.local_port);
    routes
}

fn record_directory() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_RUNTIME_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir);
    Some(base.join(DIRECTORY))
}

fn record_path(pid: u32) -> PathBuf {
    let directory = record_directory().unwrap_or_else(std::env::temp_dir);
    directory.join(format!("{PREFIX}{pid}.json"))
}

/// Whether a process exists. Signal 0 checks without delivering anything.
pub(crate) fn process_alive(pid: u32) -> bool {
    match i32::try_from(pid) {
        Ok(pid) if pid > 0 => unsafe { libc::kill(pid, 0) == 0 },
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_route_round_trips_through_its_record() {
        let path = record_path(std::process::id());
        write(
            "vp dev",
            &[Route {
                local_port: 5173,
                url: "https://node.ts.net:5173/".to_string(),
            }],
        )
        .expect("records");
        let routes = live_routes();
        assert!(routes.contains(&Route {
            local_port: 5173,
            url: "https://node.ts.net:5173/".to_string(),
        }));
        remove();
        assert!(!path.exists());
    }
}
