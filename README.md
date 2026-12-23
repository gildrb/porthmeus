# Porthmeus

Porthmeus runs a development command, discovers its loopback HTTP server, and publishes a private Tailscale Serve HTTPS URL. The browser can run on another tailnet device; source, builds, and server stay on the development machine.

## Install

```sh
curl -fsSL https://porthmeus.com/install | sh
```

- Linux and macOS, x64 and arm64. Installs `porthmeus`, its `p` alias, and
  `porthmeus-publisher` in `~/.local/bin`, without sudo. Only historical releases 0.4.0, 0.4.2,
  0.4.3 and 0.5.0 use the publisher-free format; other releases require both binaries. Downloads
  are checked against the release's `SHA256SUMS`; all required binaries must pass validation
  before replacements. Rerunning updates. Pin with
  `curl -fsSL https://porthmeus.com/install | sh -s -- 0.6.1`.
- Native Rust binaries; no language runtime. Tailscale is required separately. Installing the
  publisher does not grant it root access.
- Nix: `nix profile install github:gildrb/porthmeus/porthmeus-v0.6.1`. Declarative configurations can pin that flake input and import its `nixosModules.default`, `darwinModules.default`, or `homeManagerModules.default`; `overlays.default` is also exported.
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

Before spawning a command, Porthmeus also checks for a same-project process already running that command outside Porthmeus. If exactly one match is found, it adopts the process instead of starting a duplicate and publishes its routes; Porthmeus does not own or stop that process, so stop or idle expiry only unpublishes the routes. Multiple unrelated matches are reported with their PIDs; stop the extras or select one with `--target`. Explicit `--target` skips this automatic detection.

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

Run `p skill` for the bundled, version-matched [agent instructions](skills/porthmeus/SKILL.md),
including the canonical workflow for reusing a session, viewing and verifying web changes through
its actual Porthmeus URL, and stopping only a newly created validation session. Use Porthmeus rather
than a parallel raw preview server. `p --help` lists commands and examples; no provider SDK is needed.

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
- Each session removes only its own routes; `tailscale serve reset` is never run. Tailscale 1.106
  and later requires root to submit the whole Serve config while it contains a filesystem-path or
  Unix-socket route, even another service's. `--operator` does not grant that permission. Keep those
  routes intact; use the optional delegated publisher below rather than running development as root.
- Certificate names are public in Certificate Transparency logs; the site is not.

### Delegated publication

**One administrator activation; then ordinary `p vp dev`, without a password prompt. Never run
`sudo p`, `sudo porthmeus`, or the development command as root.**

Use this opt-in when another service's protected Unix-socket or filesystem route prevents normal
Serve publication. Existing NixOS and nix-darwin module imports still install only the package
unless enabled. Home Manager and the shell installer do not install privilege rules.

Pin your Porthmeus flake input to a reviewed revision containing publisher support; older releases
do not provide these options. In your host configuration, import the module and name the accounts
that may publish:

```nix
{
  imports = [ inputs.porthmeus.nixosModules.default ];
  programs.porthmeus.publisher = {
    enable = true;
    users = [ "alice" ];
  };
}
```

For nix-darwin, use `inputs.porthmeus.darwinModules.default` instead. Replace `alice` with your
existing account name. The allowlist must be nonempty; names start with a lowercase letter or
underscore, followed by letters, digits, underscores or hyphens, with an optional final `$`.

An administrator reviews and activates this configuration once through the host's normal
`sudo nixos-rebuild switch` or `sudo darwin-rebuild switch` workflow, including its usual flake
selection. Open a new login shell afterward, then run `p vp dev` normally. No privileged daemon
or additional per-project setup is needed.

The module sets `PORTHMEUS_PUBLISHER` to an absolute, immutable `porthmeus-publish` launcher.
It uses noninteractive `sudo` to execute only the exact Nix-store `porthmeus-publisher`, with no
arguments, `NOPASSWD` and `NOSETENV`. Only the explicit accounts receive that grant. The launcher
is available system-wide, but other accounts are denied. Password prompts and automatic privilege
fallback are disabled; a denial is an error, not a reason to run `sudo p`.

The root helper accepts only bounded numeric loopback/HTTPS port requests, checks the node DNS name
against the local daemon, and uses standard tailscaled LocalAPI sockets. It cannot accept a command,
file path, Unix-socket target, arbitrary host or URL, or change Tailscale preferences. Development
commands, bridges, logs and session controls remain owned by your ordinary account. Closing the
session's input lease removes only its foreground Serve routes; other services' protected routes
remain intact.

**Trust limit:** allowlisted accounts can expose loopback HTTP services on this node to clients
permitted by its tailnet rules; this is not a per-project authorization boundary. Review that
authority before granting it. Never authorize a publisher in `~/.local/bin`, a mise directory, or
another user-writable path. Updating an installer-managed binary does not update or authorize the
root helper: that requires a reviewed Nix configuration update. To revoke access, remove the
account or disable the option and activate the configuration again. Existing sessions must also
be stopped to close their live publication leases.

Without `PORTHMEUS_PUBLISHER`, publication keeps its normal LocalAPI/CLI behavior. When explicitly
set, it must be an absolute executable path; empty or relative values fail. Delegated mode requires
a standard local tailscaled socket and does not use `--tailscale-cli` as a privilege fallback.

A configured launcher is a trusted, cooperative protocol participant. It must exec the installed
helper through the approved privilege boundary, preserve its stdin lease, and terminate when that
lease closes. The standard immutable helper cancels on EOF. A custom executable that ignores EOF
cannot be forcibly stopped by the unprivileged client without additional root authority.
Porthmeus never signals root PIDs; bounded cleanup reports failure rather than claiming termination.

## Check changes

Rust uses two spaces and a hard 100-character source limit, including comments and literals.
Run `cargo fmt --check`, `sh scripts/check-style.sh`, and
`cargo clippy --all-targets --locked -- -D warnings`.

Bazel builds the library, binaries and every test target with `rules_rust` and the locked
crate universe:

```sh
bazel build //:porthmeus-bin //:porthmeus-publisher
bazel test //...
```

`crates/porthmeus-core` holds the dependency-free scalar helpers proved with Anneal. From that
directory run `cargo anneal verify --request anneal-request.json`, or `sh scripts/check-anneal.sh`.
The Lean proof checks that every canonical `u32` returns `0` or itself, rejecting `0` and ids above
`i32::MAX` before either reaches `libc::kill`; no extra hypotheses beyond the 32-bit input
truncation are assumed. On NixOS the declarative `anneal` wrapper supplies the loader environment.

CI runs the Bazel tests and the Cargo/Nix gates; the release workflow remains Cargo-based.

## References

| Subject | Where |
| --- | --- |
| Tailscale Serve | https://tailscale.com/kb/1242/tailscale-serve |
| MagicDNS | https://tailscale.com/kb/1081/magicdns |
| Release process | [docs/release.md](docs/release.md) |

## License

MIT. See [LICENSE](LICENSE).
