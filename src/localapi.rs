//! Minimal client for tailscaled's LocalAPI over its Unix socket. Porthmeus holds
//! the foreground Serve session itself instead of keeping a `tailscale serve`
//! process (a ~28 MB Go runtime) alive for the whole run.

use serde::Deserialize;
use std::io::{ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::fs::FileTypeExt;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::Duration;

/// Where tailscaled listens: Linux distributions, then the open-source
/// macOS daemon. The macOS GUI app has no socket; Porthmeus uses its CLI.
const SOCKETS: [&str; 3] = [
    "/run/tailscale/tailscaled.sock",
    "/var/run/tailscale/tailscaled.sock",
    "/var/run/tailscaled.socket",
];
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
const SET_ATTEMPTS: u64 = 4;
/// NotifyInitialState: the first notification carries this watch session's
/// SessionID, which the Serve route is keyed by. Every later notification is
/// discarded by `Session::drain`. tailscaled rejects the removed
/// NotifyRateLimit (1 << 8) and NotifyInitialNetMap (1 << 3) bits with a 400.
const WATCH_MASK: u32 = 1 << 1;

pub struct LocalApi {
    socket: PathBuf,
}

struct Response {
    status: u16,
    etag: Option<String>,
    body: Vec<u8>,
}

/// A foreground Serve route. tailscaled deletes it when this connection
/// closes, including when Porthmeus is killed outright.
pub struct Session {
    stream: UnixStream,
    /// Routes Porthmeus left out of the Serve config because tailscaled
    /// reserved them for root.
    dropped_routes: Option<Vec<String>>,
}

impl Session {
    /// The routes Porthmeus had to leave out of the Serve config. The
    /// services that own them restore them.
    pub fn dropped_routes(&self) -> Option<&[String]> {
        self.dropped_routes.as_deref()
    }
}

#[derive(Deserialize)]
struct Notify {
    #[serde(rename = "SessionID", default)]
    session_id: String,
}

impl LocalApi {
    pub fn discover() -> Option<Self> {
        SOCKETS.iter().find_map(|path| {
            let is_socket = std::fs::metadata(path)
                .map(|metadata| metadata.file_type().is_socket())
                .unwrap_or(false);
            is_socket.then(|| Self {
                socket: PathBuf::from(path),
            })
        })
    }

    pub fn status(&self) -> Result<String, String> {
        let response = self.exchange("GET", "/localapi/v0/status?peers=false", None, None)?;
        expect_ok(&response, "status")?;
        String::from_utf8(response.body).map_err(|error| format!("parse status: {error}"))
    }

    /// The Serve config JSON and its ETag.
    pub fn serve_config(&self) -> Result<(String, String), String> {
        let response = self.exchange("GET", "/localapi/v0/serve-config", None, None)?;
        expect_ok(&response, "Serve config")?;
        let etag = response
            .etag
            .ok_or("read Serve config: tailscaled sent no ETag")?;
        let body = String::from_utf8(response.body)
            .map_err(|error| format!("parse Serve config: {error}"))?;
        Ok((body, etag))
    }

    /// Opens a watch session and adds every route in `routes` as its
    /// foreground routes, retrying when another client changed the config.
    pub fn open_route(&self, routes: &[PublishedRoute]) -> Result<Session, String> {
        let (stream, session_id) = self.watch()?;
        let mut dropped_routes = None;
        for attempt in 1..=SET_ATTEMPTS {
            let (config, etag) = self.serve_config()?;
            let configured = crate::tailscale::parse_serve_config(&config)?;
            for route in routes {
                if configured.uses_port(route.https_port) {
                    return Err(format!(
                        "HTTPS port {} is already configured in Tailscale Serve; choose another with --https",
                        route.https_port
                    ));
                }
            }
            let body = with_foreground_routes(&config, &session_id, routes)?;
            let mut response = self.exchange(
                "POST",
                "/localapi/v0/serve-config",
                Some(&etag),
                Some(body.as_bytes()),
            )?;
            if is_root_only_refusal(&response) {
                // tailscaled refuses the whole config for a non-root caller
                // while it holds a route only root may set. Write it without
                // those routes; the service that owns them restores them.
                let mut document: serde_json::Value = serde_json::from_str(&config)
                    .map_err(|error| format!("parse Serve config: {error}"))?;
                let removed = drop_root_only_routes(&mut document);
                if !removed.is_empty() {
                    let stripped = serde_json::to_string(&document)
                        .map_err(|error| format!("encode Serve config: {error}"))?;
                    let body = with_foreground_routes(&stripped, &session_id, routes)?;
                    response = self.exchange(
                        "POST",
                        "/localapi/v0/serve-config",
                        Some(&etag),
                        Some(body.as_bytes()),
                    )?;
                    dropped_routes = Some(removed);
                }
            }
            match response.status {
                200 => {
                    stream
                        .set_nonblocking(true)
                        .map_err(|error| format!("configure Serve session: {error}"))?;
                    return Ok(Session {
                        stream,
                        dropped_routes,
                    });
                }
                // Another client changed the config between read and write.
                412 if attempt < SET_ATTEMPTS => {
                    std::thread::sleep(Duration::from_millis(100 * attempt));
                }
                _ => return Err(serve_failure(&response)),
            }
        }

        Err("set Serve config: the config kept changing; try again".to_string())
    }

    fn connect(&self) -> Result<UnixStream, String> {
        let stream = UnixStream::connect(&self.socket).map_err(|error| {
            format!(
                "connect to tailscaled at {}: {error}",
                self.socket.display()
            )
        })?;
        stream
            .set_read_timeout(Some(REQUEST_TIMEOUT))
            .and_then(|()| stream.set_write_timeout(Some(REQUEST_TIMEOUT)))
            .map_err(|error| format!("configure tailscaled socket: {error}"))?;
        Ok(stream)
    }

    fn exchange(
        &self,
        method: &str,
        path: &str,
        if_match: Option<&str>,
        body: Option<&[u8]>,
    ) -> Result<Response, String> {
        let mut stream = self.connect()?;
        let mut request = Vec::with_capacity(256 + body.map_or(0, <[u8]>::len));
        write!(
            request,
            "{method} {path} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n"
        )
        .and_then(|()| match if_match {
            Some(etag) => write!(request, "If-Match: {etag}\r\n"),
            None => Ok(()),
        })
        .and_then(|()| match body {
            Some(body) => write!(
                request,
                "Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )
            .map(|()| request.extend_from_slice(body)),
            None => request.write_all(b"\r\n"),
        })
        .map_err(|error| error.to_string())?;
        stream
            .write_all(&request)
            .map_err(|error| format!("{method} {path}: {error}"))?;
        drop(request);
        let mut raw = Vec::new();
        stream
            .take(MAX_RESPONSE_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|error| format!("{method} {path}: {error}"))?;
        if raw.len() > MAX_RESPONSE_BYTES {
            return Err(format!("{method} {path}: response too large"));
        }
        parse_response(raw).map_err(|error| format!("{method} {path}: {error}"))
    }

    /// Starts an IPN bus watch and returns the stream plus its session ID.
    fn watch(&self) -> Result<(UnixStream, String), String> {
        let mut stream = self.connect()?;
        // Connection: close makes an error answer end the stream; a 200
        // watch stays open for as long as the session lives.
        write!(
            stream,
            "GET /localapi/v0/watch-ipn-bus?mask={WATCH_MASK} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n"
        )
        .map_err(|error| format!("watch tailscaled: {error}"))?;
        let mut raw = Vec::with_capacity(1024);
        let mut chunk = [0u8; 1024];
        let first_line = loop {
            if let Some(line) = first_notify(&raw)? {
                break line;
            }
            if raw.len() > MAX_RESPONSE_BYTES {
                return Err("watch tailscaled: response too large".to_string());
            }
            match stream.read(&mut chunk) {
                Ok(0) => {
                    let response = parse_response(raw)?;
                    return Err(describe_failure(&response, "watch tailscaled"));
                }
                Ok(read) => raw.extend_from_slice(&chunk[..read]),
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(error) => return Err(format!("watch tailscaled: {error}")),
            }
        };
        let notify: Notify = serde_json::from_slice(&first_line)
            .map_err(|error| format!("parse tailscaled notification: {error}"))?;
        if notify.session_id.is_empty() {
            return Err("tailscaled sent no Serve session ID".to_string());
        }
        stream
            .set_read_timeout(None)
            .map_err(|error| format!("configure Serve session: {error}"))?;
        Ok((stream, notify.session_id))
    }
}

impl Session {
    pub fn fd(&self) -> RawFd {
        self.stream.as_raw_fd()
    }

    /// Discards pending notifications without parsing them. Returns false
    /// once tailscaled ended the session (restart, reset, or config change).
    pub fn drain(&mut self) -> bool {
        let mut buffer = [0u8; 4096];
        loop {
            match self.stream.read(&mut buffer) {
                Ok(0) => return false,
                Ok(_) => {}
                Err(error) if error.kind() == ErrorKind::WouldBlock => return true,
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return false,
            }
        }
    }
}

/// One route Porthmeus publishes: an HTTPS port on the node, its authority,
/// and the loopback bridge serving it.
#[derive(Clone, Debug)]
pub struct PublishedRoute {
    pub https_port: u16,
    pub authority: String,
    pub bridge_url: String,
}

/// Inserts this session's routes into the config without touching any other
/// field: tailscaled decodes the body into its own struct, so the round trip
/// through a generic value keeps everything it sent.
fn with_foreground_routes(
    config: &str,
    session_id: &str,
    routes: &[PublishedRoute],
) -> Result<String, String> {
    let mut document: serde_json::Value =
        serde_json::from_str(config).map_err(|error| format!("parse Serve config: {error}"))?;
    if document.is_null() {
        document = serde_json::Value::Object(serde_json::Map::new());
    }
    let Some(root) = document.as_object_mut() else {
        return Err("parse Serve config: expected an object".to_string());
    };
    let foreground = root
        .entry("Foreground")
        .or_insert_with(|| serde_json::Value::Object(serde_json::Map::new()));
    if foreground.is_null() {
        *foreground = serde_json::Value::Object(serde_json::Map::new());
    }
    let Some(foreground) = foreground.as_object_mut() else {
        return Err("parse Serve config: Foreground is not an object".to_string());
    };
    let mut tcp = serde_json::Map::new();
    let mut web = serde_json::Map::new();
    for route in routes {
        tcp.insert(
            route.https_port.to_string(),
            serde_json::json!({ "HTTPS": true }),
        );
        web.insert(
            route.authority.clone(),
            serde_json::json!({ "Handlers": { "/": { "Proxy": route.bridge_url } } }),
        );
    }
    foreground.insert(
        session_id.to_string(),
        serde_json::json!({ "TCP": tcp, "Web": web }),
    );
    serde_json::to_string(&document).map_err(|error| format!("encode Serve config: {error}"))
}

fn expect_ok(response: &Response, label: &str) -> Result<(), String> {
    if response.status == 200 {
        Ok(())
    } else {
        Err(describe_failure(response, &format!("read {label}")))
    }
}

fn describe_failure(response: &Response, action: &str) -> String {
    let text = String::from_utf8_lossy(&response.body);
    let text = text.trim();
    if response.status == 403 {
        return format!(
            "{action}: tailscaled denied access ({text}); an administrator can allow it with: sudo tailscale set --operator=$USER"
        );
    }
    format!("{action}: tailscaled answered {} {text}", response.status)
}

/// tailscaled's answer to a write it reserves for root: the whole config is
/// checked, so one route only root may set, even another service's, refuses
/// Porthmeus's own route. Wording unchanged since the rule appeared in 1.106.
const ROOT_ONLY_REFUSAL: &str = "must be root to serve a path or Unix socket";

/// A refused Serve config write. tailscaled decides; this only says what the
/// caller can do about a root-only route already in the config.
fn serve_failure(response: &Response) -> String {
    if !is_root_only_refusal(response) {
        return describe_failure(response, "set Serve config");
    }
    "set Serve config: tailscaled needs root while the Serve config holds a route only root may set, such as another service's Unix-socket proxy (see `tailscale serve status`); serve those over loopback TCP, or run porthmeus as root".to_string()
}

/// tailscaled's refusal of a write it reserves for root.
fn is_root_only_refusal(response: &Response) -> bool {
    response.status == 401 && String::from_utf8_lossy(&response.body).contains(ROOT_ONLY_REFUSAL)
}

/// A target only root may set: a Unix socket.
fn forwards_to_unix_socket(target: &str) -> bool {
    target.starts_with("unix:")
}

/// A handler only root may set: it serves a filesystem path, or it forwards
/// to a Unix socket.
fn handler_is_root_only(handler: &serde_json::Value) -> bool {
    handler
        .get("Path")
        .and_then(|path| path.as_str())
        .is_some_and(|path| !path.is_empty())
        || handler
            .get("Proxy")
            .and_then(|proxy| proxy.as_str())
            .is_some_and(forwards_to_unix_socket)
}

/// What a handler serves: the path it exposes, or the target it forwards to.
fn handler_target(handler: &serde_json::Value) -> &str {
    handler
        .get("Path")
        .and_then(|path| path.as_str())
        .filter(|path| !path.is_empty())
        .or_else(|| handler.get("Proxy").and_then(|proxy| proxy.as_str()))
        .unwrap_or_default()
}

/// Removes every route only root may set from a Serve config and names them.
/// tailscaled applies the rule to the whole config, so one such route, even
/// another service's, refuses every write from a non-root caller.
fn drop_root_only_routes(document: &mut serde_json::Value) -> Vec<String> {
    let mut removed = Vec::new();
    if let Some(web) = document
        .get_mut("Web")
        .and_then(serde_json::Value::as_object_mut)
    {
        let mut emptied = Vec::new();
        for (authority, route) in web.iter_mut() {
            let Some(handlers) = route
                .get_mut("Handlers")
                .and_then(serde_json::Value::as_object_mut)
            else {
                continue;
            };
            let mut root_only = Vec::new();
            for (path, handler) in handlers.iter_mut() {
                if handler_is_root_only(handler) {
                    root_only.push(path.clone());
                }
            }
            for path in root_only {
                let handler = handlers.remove(&path).unwrap_or(serde_json::Value::Null);
                removed.push(format!("{authority}{path} → {}", handler_target(&handler)));
            }
            if handlers.is_empty() {
                emptied.push(authority.clone());
            }
        }
        for authority in emptied {
            web.remove(&authority);
        }
    }
    if let Some(tcp) = document
        .get_mut("TCP")
        .and_then(serde_json::Value::as_object_mut)
    {
        let mut unix = Vec::new();
        for (port, entry) in tcp.iter() {
            if entry
                .get("TCPForward")
                .and_then(|target| target.as_str())
                .is_some_and(forwards_to_unix_socket)
            {
                unix.push(port.clone());
            }
        }
        for port in unix {
            if let Some(entry) = tcp.remove(&port) {
                let target = entry
                    .get("TCPForward")
                    .and_then(|target| target.as_str())
                    .unwrap_or_default();
                removed.push(format!("TCP {port} → {target}"));
            }
        }
    }
    removed
}

fn head_end(raw: &[u8]) -> Option<usize> {
    raw.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
}

struct Head {
    status: u16,
    chunked: bool,
    etag: Option<String>,
}

fn parse_head(head: &[u8]) -> Result<Head, String> {
    let text = std::str::from_utf8(head).map_err(|_| "invalid response head".to_string())?;
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or("invalid response status")?;
    let mut chunked = false;
    let mut etag = None;
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            chunked = value.eq_ignore_ascii_case("chunked");
        } else if name.eq_ignore_ascii_case("etag") {
            etag = Some(value.to_string());
        }
    }
    Ok(Head {
        status,
        chunked,
        etag,
    })
}

fn parse_response(mut raw: Vec<u8>) -> Result<Response, String> {
    let end = head_end(&raw).ok_or("truncated response")?;
    let head = parse_head(&raw[..end])?;
    let body = if head.chunked {
        let (decoded, _) = decode_chunks(&raw[end..])?;
        decoded
    } else {
        raw.drain(..end);
        raw
    };
    Ok(Response {
        status: head.status,
        etag: head.etag,
        body,
    })
}

/// Decodes complete chunks; returns the payload and whether the terminating
/// zero-size chunk was seen.
fn decode_chunks(mut data: &[u8]) -> Result<(Vec<u8>, bool), String> {
    let mut payload = Vec::with_capacity(data.len());
    loop {
        let Some(line_end) = data.windows(2).position(|window| window == b"\r\n") else {
            return Ok((payload, false));
        };
        let size_text = std::str::from_utf8(&data[..line_end]).map_err(|_| "invalid chunk size")?;
        let size_text = size_text.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_text, 16).map_err(|_| "invalid chunk size")?;
        if size == 0 {
            return Ok((payload, true));
        }
        let start = line_end + 2;
        let Some(stop) = start.checked_add(size) else {
            return Err("invalid chunk size".to_string());
        };
        if data.len() < stop + 2 {
            return Ok((payload, false));
        }
        payload.extend_from_slice(&data[start..stop]);
        data = &data[stop + 2..];
    }
}

/// The first newline-terminated JSON notification of a watch response, once
/// it has fully arrived. Non-200 answers are reported as errors by the caller
/// after the server closes the connection.
fn first_notify(raw: &[u8]) -> Result<Option<Vec<u8>>, String> {
    let Some(end) = head_end(raw) else {
        return Ok(None);
    };
    let head = parse_head(&raw[..end])?;
    if head.status != 200 {
        return Ok(None);
    }
    let payload = if head.chunked {
        decode_chunks(&raw[end..])?.0
    } else {
        raw[end..].to_vec()
    };
    Ok(payload
        .iter()
        .position(|byte| *byte == b'\n')
        .map(|newline| payload[..newline].to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn drops_only_the_routes_root_may_set() {
        let config = r#"{
            "TCP": {
                "3443": { "HTTPS": true },
                "7297": { "TCPForward": "unix:/run/rex/serve.sock" }
            },
            "Web": {
                "host:3443": { "Handlers": { "/": { "Proxy": "http://127.0.0.1:3443" } } },
                "host:7297": { "Handlers": { "/": { "Proxy": "unix:/run/rex/serve.sock" } } },
                "host:9000": { "Handlers": { "/": { "Path": "/srv/files" } } }
            }
        }"#;
        let mut document: serde_json::Value = serde_json::from_str(config).expect("valid config");
        let dropped = drop_root_only_routes(&mut document);
        assert_eq!(dropped.len(), 3);
        assert!(dropped
            .iter()
            .any(|route| route.contains("unix:/run/rex/serve.sock")));
        assert!(dropped.iter().any(|route| route.contains("/srv/files")));
        // The loopback proxy and the plain HTTPS entry stay.
        assert!(document["Web"]["host:3443"]["Handlers"]["/"]["Proxy"] == "http://127.0.0.1:3443");
        assert!(document["TCP"]["3443"]["HTTPS"] == true);
        // The routes only root may set are gone.
        assert!(document["Web"].get("host:7297").is_none());
        assert!(document["Web"].get("host:9000").is_none());
        assert!(document["TCP"].get("7297").is_none());
    }

    #[test]
    fn keeps_a_config_without_root_only_routes() {
        let config = r#"{
            "Web": { "host:3443": { "Handlers": { "/": { "Proxy": "http://127.0.0.1:3443" } } } }
        }"#;
        let mut document: serde_json::Value = serde_json::from_str(config).expect("valid config");
        assert!(drop_root_only_routes(&mut document).is_empty());
        assert!(document["Web"]["host:3443"]["Handlers"]["/"]["Proxy"] == "http://127.0.0.1:3443");
    }

    #[test]
    fn recognizes_the_root_only_refusal() {
        let refusal = Response {
            status: 401,
            etag: None,
            body: b"must be root to serve a path or Unix socket".to_vec(),
        };
        assert!(is_root_only_refusal(&refusal));
        let other = Response {
            status: 401,
            etag: None,
            body: b"something else".to_vec(),
        };
        assert!(!is_root_only_refusal(&other));
        let forbidden = Response {
            status: 403,
            etag: None,
            body: b"must be root to serve a path or Unix socket".to_vec(),
        };
        assert!(!is_root_only_refusal(&forbidden));
    }
}
