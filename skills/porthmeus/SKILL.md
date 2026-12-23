---
name: porthmeus
description: Expose and reuse development servers privately across a Tailscale tailnet with the p CLI, including detached sessions and versioned JSON for agents.
---

# Expose development servers privately

Porthmeus publishes loopback HTTP servers as private HTTPS URLs on the current Tailscale node. Use `p` (or `porthmeus`) on the machine running the server; open the returned URL from another authorized tailnet device. This is not a public tunnel.

## Validate web changes through Porthmeus

Use the structured CLI as the tool boundary; no additional browser server, MCP server or framework
is needed. Inspect and verify your own web changes through the published URL, not a parallel raw
development or preview server.

1. Run `p skill` for the installed version. Inspect the project's canonical working directory,
   normal development command and declared environment before launching anything. Load that
   environment into the parent process that runs `p`: in particular, a project's
   `PORTHMEUS_IGNORE` must already apply to `p`. Starting `vp` or mise inside the child cannot
   retroactively configure its running parent. Never nest `p` around another Porthmeus wrapper.
2. From that directory, inspect `p list --json` and any already-open Porthmeus browser URL. Check
   the exact `cwd` and command argv, not just a matching port. Then use
   `p start --json` followed by the project's normal development command, for example
   `p start --json vp dev`. Exact directory/argv matching reuses the existing session; do not
   start a separate raw server when a session already exists.
3. Capture `session.session_id`, the original `reused` result and
   `session.primary_route.url` from the successful response. Preserve that historical ownership
   record: a later `start` may report `reused:true` even for a session you originally created.
   Never invent a session identity or derive a URL from a hostname, local port or helper mapping.
   A missing primary URL is not successful browser readiness.
4. Open the actual returned `primary_route.url` in the browser, reusing its already-open tab when
   available. Navigate to the changed page or route and exercise the changed behavior there.
   Verify actual HTTPS/HTTP responses, navigation and relevant API requests, and inspect browser
   console/network errors. Do not substitute `localhost`, a screenshot from another server, or
   the startup acknowledgment for evidence that the changed page works.
5. If the project uses HMR, verify its real WSS connection through the published route and an
   actual hot update in that page. Confirm the connection did not fall back to a localhost
   WebSocket. Use only returned helper URLs when a separate helper is necessary; keep exact
   Host/Origin checks intact. Report what you observed, and any unverified behavior; do not
   claim HMR from an HTTP success or invent a successful preview when publication, browser,
   navigation or WSS fails. Read the structured error and live log, fix the cause, then retry.
6. For validation-only work, inspect `p list --json` again and stop only the exact session you
   newly created, using `p stop SESSION_ID --json`. Never stop a session whose original
   `reused` result was true, or substitute a new session identity after a restart. If the user
   wants to view the result, leave your new session running with the finite default 30-minute
   idle timeout and provide its actual URL and session ID. Do not use `--idle-timeout 0` merely
   to show work. Preserve a reused user's session and its existing lifetime unchanged.

## Find an existing session before starting one

Run `p list --json`. It returns `{"schema_version":1,"sessions":[...]}` containing only this user's reachable Porthmeus control endpoints. Each session has `session_id`, canonical `cwd`, exact `command` argv, `primary_route`, `helper_routes`, and `log_path` (null for foreground sessions). A route has `local_port` and `url`; a starting session has null `primary_route`. Session identifiers are opaque 32-character lowercase hexadecimal identities, not process IDs.

Treat inspection failures as errors, not proof that no session exists. Do not start a replacement or
infer ownership from a PID, port, working directory, or process ancestry when control inspection fails.

`p url` prints the existing plain HTTPS URL lines, unchanged. `p url 5173` selects a local port. `p url [port] --json` returns the same versioned session envelope as `list`, filtering sessions by either primary or helper port when a port is given. An empty JSON lookup succeeds with an empty array; plain `url` exits 1 when no URL exists.

## Start a detached session and wait for readiness

From the project's directory, run:

```sh
p start --json vp dev
```

All normal runner options precede the command. Put `--json` before the child command; child arguments are passed unchanged. Use `--` before commands whose names collide with subcommands. `--target http://127.0.0.1:5173` selects an explicit loopback server and may be used without a command to attach without owning that server.

`start` waits for real route readiness, then returns `{"schema_version":1,"reused":false,"session":{...}}`. An explicit loopback target must also answer an HTTP/1.x request before success; any HTTP status establishes connectivity, not application health. Automatic discovery uses the runner's HTTP listener selection. The same canonical directory and exact argv reuse the existing session (`reused:true`), including waiting for an in-progress startup. Target-only attachments also distinguish their target and requested route. Reused sessions retain their original publication options, idle timeout, and foreground/detached lifetime: reusing a foreground session does not detach it. Different directories or different argv are different sessions. If a same-project process running the requested command is already running outside Porthmeus, Porthmeus adopts it automatically instead of spawning a duplicate: it publishes the process's routes but does not own or stop it, so stop or idle expiry only unpublishes those routes. Multiple unrelated matches are reported with their PIDs; stop the extras or use `--target`. Explicit `--target` skips automatic detection. LocalAPI can publish discovered helpers; CLI fallback publishes only the primary route. Use only returned helper routes.

Plain `p start ...` prints the application URL on its first stdout line and its session identity on stderr. JSON mode emits exactly one result on stdout; progress and child stdout/stderr go to the managed log. Startup failure includes the captured log tail in its JSON error. Detached sessions have no controlling terminal and survive terminal or SSH disconnects. `--timeout` gives discovery one bounded budget, then publication/readiness a fresh budget of the same duration (default 30 seconds each). Explicit targets skip discovery. Managed start allows both bounded phases plus a short cleanup margin.

For interactive foreground work, prefix the normal development command with `p`, for example
`p vp dev`. It stays attached, inherits normal stdin/stdout/stderr, handles terminal signals normally,
and is managed: it appears in `list` and accepts precise session stops.

Sessions started before this management API existed still work with plain `p url`, but cannot supply trustworthy exact argv or a control identity. Machine `start` returns `legacy_session` with the existing URL and restart guidance rather than inventing control or launching another server; restart the original foreground session normally to migrate it.

## Stop only the selected session

Inspect `p list --json` again before cleanup, then run `p stop SESSION_ID --json` only for the intended
returned identities. Success is `{"schema_version":1,"session_id":"...","stopped":true}` only after owned
command-tree and route cleanup and managed-log removal. Stop uses a private, user-owned Unix control
endpoint; never substitute a PID, guess a replacement identity after restart, kill another server,
reset Tailscale Serve, use root, or stop unrelated routes. Stopping a target-only attachment unpublishes
its routes without stopping the external server. A failed stop remains a failure; never fall back to
PID signals.

For terminal batch cleanup, `p dashboard` opens managed sessions; external and legacy listeners are
excluded from batches. The
[dashboard controls](https://github.com/gildrb/porthmeus#manage-sessions) document marking and one
confirmation for a frozen set of session IDs.

Versioned errors have `{"schema_version":1,"error":{"code":"...","message":"...","logs":"..."}}`. Exit codes: 0 success, 1 operational/startup failure, 2 invalid usage, 3 missing or stale session, 4 deadline exceeded. Do not retry a failed start blindly: read its error and log tail, then inspect `list`.

## Keep sessions private and bounded

Keep the default idle timeout of 30 minutes without an authorized HTTP request. Use `--idle-timeout 0`
to disable expiry only when explicitly requested. Rejected Host/Origin traffic, WebSocket frames and
pings do not keep a session alive. Managed stdout/stderr logs retain at most the latest 64 KiB per live
session and are removed on termination, including supervisor death once its owned command guardians
finish cleanup. Read `log_path` while the session is live; do not assume logs persist afterward.

State and control endpoints live in private per-user directories beneath `XDG_RUNTIME_DIR`, or the system temporary directory when unset. Long runtime paths use a short private `/tmp` control/log directory keyed by the original location, avoiding Unix socket path limits. Session-lock files intentionally remain to prevent duplicate ownership races; they are not running sessions. Only HTTP loopback targets are accepted. Host and Origin checks remain enforced.

For remote frontend work, use relative or same-origin browser API/WebSocket URLs. Browser `localhost` refers to the viewing device, not the development machine. When a helper route is necessary, use its returned tailnet HTTPS URL rather than inventing a port mapping. An Origin must match the exact HTTPS route authority, including its port, not merely the same node hostname. Do not weaken CORS, Host, Origin, TLS, or authentication checks to make remote access work.

If publication needs root because another service owns a protected Unix-socket or filesystem
Serve route, use the administrator's optional delegated publisher. After one-time setup, run
ordinary `p vp dev` without a password prompt; never run `sudo p` or a development command as root.
Follow the canonical [setup and trust limits](https://github.com/gildrb/porthmeus#delegated-publication);
the shell installer and Home Manager do not grant publication privileges. A configured publisher
failure is an error, never permission to delete another service's route or retry with root.

## Obtain instructions for the installed version

`p skill` prints this exact bundled document. `p --help` lists commands, options, and examples. Prefer these version-matched instructions over personal agent configuration or provider-specific SDKs.
