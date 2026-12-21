# Porthmeus

Porthmeus runs a development command, discovers its loopback HTTP server, and publishes a private Tailscale Serve HTTPS URL. The browser can run on another tailnet device; source, builds, and server stay on the development machine.

## Install

```sh
curl -fsSL https://porthmeus.com/install | sh
```

- Linux and macOS, x64 and arm64. Installs `porthmeus` and its `p` alias in `~/.local/bin`, without sudo. Downloads are checked against the release's `SHA256SUMS`; rerunning updates. Pin with `curl -fsSL https://porthmeus.com/install | sh -s -- 0.6.0`.
- One native Rust binary; no language runtime. Tailscale is required separately.
- Nix: `nix profile install github:gildrb/porthmeus/porthmeus-v0.6.0`. Declarative configurations can pin that flake input and import its `nixosModules.default`, `darwinModules.default`, or `homeManagerModules.default`; `overlays.default` is also exported.
- Source: `cargo install --path .` (Rust 1.80+) or `nix build`.

## Run a server

Prefix the normal development command with `p`, from the project's directory:

```sh
p vp dev
```

This stays in the foreground with normal terminal input and signals. Open the printed HTTPS URL from an authorized tailnet device.

For a session that survives terminal or SSH disconnects:

```sh
p start --json vp dev
p list --json
p url 5173 --json
p stop SESSION_ID --json
```

`start` waits for route readiness and returns its URL and opaque `session_id`. Replace `SESSION_ID` with that identity, never a PID. Plain `p start ...` prints the app URL first; `p url [port]` keeps the plain URL lookup. Stop waits for owned process and route cleanup, then removes the managed log.

The same canonical directory and exact command argv reuse one session, including waiting for an in-progress startup. The first launch's publication options, idle timeout, and foreground/detached lifetime remain unchanged; reusing a foreground session does not detach it. Different directories or argv create separate sessions. A target-only attachment also distinguishes its target and requested HTTPS port, and never owns the external server.

## Select ports and bound startup

| Option | Behavior |
| --- | --- |
| `--target http://127.0.0.1:8080` | Select an explicit loopback HTTP server; omit the command to attach without starting or owning it. |
| `--https 9443` | Choose the app's HTTPS port. Otherwise use its local port or the next free port. |
| `--ignore 4774,9229` | Exclude helper ports from app selection; also read from `PORTHMEUS_IGNORE`. |
| `--timeout 30s` | Bound discovery, then publication, with a separate absolute budget per phase. Explicit targets skip discovery. Managed launch allows a bounded cleanup margin. |
| `--idle-timeout 30m` | Stop after 30 minutes without an authorized HTTP request; `0` disables expiry when persistence is explicitly needed. |
| `--tailscale-cli path` | Select the CLI fallback on machines without a tailscaled LocalAPI socket. |

Discovery prefers one ready (2xx/3xx) HTTP listener. Several ready listeners require `--ignore` or `--target`; a sole HTTP listener returning another status remains a fallback when discovery expires. Explicit managed targets must answer HTTP/1.x before `start` succeeds; any status proves connectivity, not application health.

LocalAPI publishes the discovered app and helper loopback listeners, app first. Ignored selection ports can still appear as helpers. Each route prints its HTTPS URL and local target. The CLI fallback publishes only the primary app route; JSON reports only routes actually published. Helper URLs must come from the returned routes, not an assumed port mapping.

## Keep sessions bounded

Idle expiry begins when publication is ready. Authorized HTTP requests reset the clock; rejected
Host/Origin traffic, WebSocket frames and pings do not. An idle HMR connection alone cannot prevent
expiry. Expiry stops the owned command and removes this session's routes; target-only attachments
unpublish without stopping the external server.

Managed stdout/stderr logs retain at most 64 KiB per live session. `log_path` names the private live log; foreground sessions have no managed log. Logs and control endpoints are removed on termination, including supervisor death. Owned command groups and CLI Serve helpers have Unix guardians; cleanup is not dependent on a terminal remaining open or an escaped descendant closing inherited output.

Commands that deliberately detach into another process group/session can escape group cleanup; development commands should not daemonize. Killing Porthmeus and its guardians together, machine failure, or uninterruptible kernel I/O cannot be repaired by an in-process guard. No unrelated or globally “stale” server is killed. Lifetime lock files remain to preserve inode-based exclusion, but consume no process or RAM after exit.

## Use from an agent

`p skill` prints the bundled, version-matched [agent instructions](skills/porthmeus/SKILL.md); `p --help` lists commands and examples. No provider SDK is needed.

JSON commands emit one stdout object with `schema_version: 1`; progress and child output stay in the managed log. Session records contain `session_id`, canonical `cwd`, exact `command` argv, `primary_route`, `helper_routes`, and nullable `log_path`. Routes contain `local_port` and `url`; an unpublished primary route is null. `list` and JSON `url` return a `sessions` array, including an empty successful result. Plain `url` exits 1 when no URL exists. `start` returns `reused` and one `session`; `stop` returns the stopped identity.

Errors contain `error.code`, `error.message`, and the captured log tail in `error.logs`. Exit codes: 0 success, 1 operational/startup failure, 2 invalid usage, 3 missing or stale session, 4 deadline exceeded. Read the failure before retrying; do not launch another server blindly.

Pre-management sessions still support plain `p url`. They cannot provide trustworthy exact argv or a control identity: machine `start` reports `legacy_session` with the existing URL and restart guidance rather than inventing ownership. Restart the original session normally to migrate.

## Connect browser APIs and HMR

Browser `localhost` means the viewing device, not the development machine. Prefer relative, same-origin API and WebSocket URLs; proxy a backend or DevTools endpoint through the app when needed. Keep development ports stable across restarts rather than allowing a tool to silently move to the next port. Do not disable Host, Origin, CORS, TLS, or authentication checks to make remote access work.

## Manage sessions

```sh
p dashboard
```

The dashboard opens in the managed-session view: one row per authenticated session ID, including
sessions still starting. Each row shows the project directory, actual command, and primary URL;
helper routes are secondary details. Both foreground `p COMMAND` and detached `p start COMMAND`
sessions appear here.

| Key | Action |
| --- | --- |
| `Space` | Toggle the current session's mark. |
| `a` | Toggle marks for all current managed sessions. |
| `x` | Review the marked session IDs, or the current session when none are marked. |
| `y` during review | Confirm the entire frozen batch once. |
| `Esc` or any other key during review | Cancel without stopping anything. |
| `Tab` | Switch between managed sessions and the all-listener inspector. |
| `r` / `q` | Refresh / quit. |

Review shows the scope and count, separating owned servers to stop from attachments to unpublish.
Marks and selection follow session IDs, not row positions. The batch freezes at review: new or
restarted sessions are never added. `y` outside review does nothing. Independent stops continue after
a failure; failed session IDs and their errors remain visible, without falling back to PID signals.

The all-listener inspector is separate. External and legacy listeners never enter managed batches;
manual process stops retain their own per-process confirmation. Control or inspection errors are
reported, not treated as an empty successful result. Machine cleanup uses `p list --json` and
`p stop SESSION_ID --json`.

The dashboard does not send HTTP keepalive requests. Leaving it open does not prevent the default
30-minute idle expiry.

## Security and setup

macOS automatic discovery requires `ps` and `lsof`; the Nix package supplies both.

- Tailscale must be signed in on both devices, with MagicDNS, HTTPS certificates, and tailnet access rules for the port. Linux normally needs operator access for the running account.
- Porthmeus bridges bind to loopback; development commands must bind their own listeners to loopback too. Serve exposes HTTPS privately under tailnet access rules, never Funnel.
- Host must match the route authority. When present, Origin must match its exact HTTPS authority, including the port; a shared node hostname is not the same origin. Rejected requests get 403 and do not extend idle expiry. Request headers are limited to 32 KiB, including the terminator, without counting buffered body bytes.
- Each session removes only its own routes; `tailscale serve reset` is never run. Tailscale 1.106 and later requires root to submit the whole Serve config while it contains a filesystem-path or Unix-socket route, even another service's. Porthmeus leaves those routes unchanged and reports the permission failure; `--operator` does not grant this root-only permission. Inspect `tailscale serve status --json` and ask the owning service's administrator to expose it over loopback TCP or provide privileged publication. Porthmeus never removes unrelated routes or elevates privileges automatically.
- Certificate names are public in Certificate Transparency logs; the site is not.

## Check changes

Rust uses two spaces and a hard 100-character source limit, including comments and literals.
Run `cargo fmt --check`, `sh scripts/check-style.sh`, and
`cargo clippy --all-targets --locked -- -D warnings`; exercise the affected tests.
The same checks gate CI and release preparation.

## References

| Subject | Where |
| --- | --- |
| Tailscale Serve | https://tailscale.com/kb/1242/tailscale-serve |
| MagicDNS | https://tailscale.com/kb/1081/magicdns |
| Release process | [docs/release.md](docs/release.md) |

## License

MIT. See [LICENSE](LICENSE).
