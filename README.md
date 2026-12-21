# Porthmeus

Open your development server on any device in your tailnet. Porthmeus runs your dev command, discovers its loopback port, and prints a private Tailscale Serve HTTPS link. Your browser stays local; code, builds, and the server stay on the development machine.

## Install

```sh
curl -fsSL https://porthmeus.com/install | sh  # macOS, Linux (x64, arm64); rerun to update
```

- Installs `porthmeus` and `p` in `~/.local/bin`, no sudo, every download checked against the release's `SHA256SUMS`. Pin a release: `curl -fsSL https://porthmeus.com/install | sh -s -- 0.4.0`
- One static Rust binary; no runtime dependencies.
- Nix: `nix profile install github:gildrb/porthmeus` (try first: `nix run github:gildrb/porthmeus -- vp dev`)
- Source: `cargo install --path .` (Rust 1.80+) or `nix build`
- The flake exports `overlays.default`, `nixosModules.default`, `darwinModules.default`, `homeManagerModules.default`.

## Use

```sh
cd /path/to/project
porthmeus vp dev  # any dev command; open the printed link (`p` is the short command)
```

- Every loopback port the dev server holds is published: the app first, then its helpers (a DevTools server, an MCP endpoint). Each prints a `Porthmeus URL:` line and its `Local target:` line; the HTTPS port is the local port number when Tailscale Serve has it free, otherwise the next free port
- `porthmeus url [port]`: print the HTTPS URLs the running Porthmeus sessions published, only that local port's with `port`; exit 1 when none. An agent reuses a published URL instead of starting a second Porthmeus (`~/.agents/skills/porthmeus`)
- `--target http://127.0.0.1:8080`: serve an explicit loopback URL instead of discovery
- `--https 8443`: choose the HTTPS port of the app's route (default: its local port)
- `--timeout 5m`: discovery and route-startup deadline (default: 30s)
- `--idle-timeout 30m`: stop after this long without an authorized HTTP request to any bridge (default: 30 minutes; `0` disables). The idle clock starts when the route is ready, not during discovery or publication startup. The initial WebSocket upgrade counts as a request; WebSocket frames, pings, backend traffic, and rejected Host/Origin requests do not reset the clock. An abandoned HMR tab therefore cannot keep a server alive forever. Expiry prints an idle message, stops the owned command, removes this session's routes, and exits successfully
- `--tailscale-cli path`: `tailscale` CLI for machines without a tailscaled local socket
- `--ignore 4774,9229`: ports discovery never selects as the app, also read from `PORTHMEUS_IGNORE`. A plugin's helper server (an MCP endpoint, an inspector) answers `GET /` too and can bind before the app, so the app's port is the one the list leaves behind. Ignored ports are still published as their own URLs
- Repeating the same command in the same canonical project directory reuses its URLs, without starting another server. While it is still starting or stopping, the second launch reports that state instead. Publication options and idle timeout stay those of the first launch. Target-only invocations (`--target` without a command) are deduplicated by directory, target, and requested HTTPS port; stopping one never stops the attached server
- Discovery fails when several listeners answer with a ready (2xx/3xx) HTTP status; an inspector's 400 or an unready helper does not compete with a ready app. Use `--target` or `--ignore` when several ready servers belong to the same command

## Dashboard

```sh
porthmeus dashboard  # list every listening server your user owns
```

Each row shows its Porthmeus URL, working directory, and command. `x` stops the row, `x` again offers a force-kill, `r` refreshes, `q` quits.

## Security

- Everything binds to 127.0.0.1. Only Tailscale exposes HTTPS: Serve, never Funnel, under your tailnet access rules.
- Host must match the route authority. When present, Origin must match its exact HTTPS authority, including the port; a shared node hostname is not the same origin. Rejected requests get 403 and do not extend idle expiry.
- Each invocation owns only its own Serve route; exit removes exactly it. `tailscale serve reset` is never run.
- Certificate names are public in Certificate Transparency logs; the site is not.

## Setup

- Tailscale signed in on both devices, with MagicDNS, HTTPS certificates, and access rules for the port.
- Linux, once: `sudo tailscale set --operator="$USER"`

## Limitations

- Not a daemon: keep a persistent terminal to survive an SSH disconnect. A small Unix guardian watches a private control socket and terminates each owned command group on parent exit, including a hard kill, with a bounded graceful interval before force-kill. CLI Serve processes are guarded too; LocalAPI routes disappear when their connection closes
- Commands that deliberately detach into a different process group/session can escape group cleanup; do not daemonize a development command. Killing both Porthmeus and its guardians, machine failure, or a process stuck in uninterruptible kernel I/O cannot be repaired by an in-process lifecycle guard. No unrelated or globally “stale” server is killed
- Session lock files remain on disk so concurrent launches always lock the same inode; they hold no running process or RAM after the session ends. Pre-upgrade sessions with a published registry record are reused where their command and working directory can be identified, but gain idle expiry and guardians only after a normal restart
- On Unix-socket builds, Tailscale 1.106 checks the whole Serve config for filesystem-path and Unix-socket routes, even another service's. Submitting that config requires root; `--operator` alone does not grant this permission. Porthmeus fails without changing existing routes. Inspect `tailscale serve status --json` and ask the owning service's administrator to expose it over loopback TCP instead, or arrange publication with the required root privilege. Porthmeus never removes another service's routes or elevates privileges automatically.

## Code style

Rust uses two spaces and a strict 100-character line limit, including comments and strings.
Check before submitting: `cargo fmt --check && sh scripts/check-style.sh`.

## References

| Subject | Where |
| --- | --- |
| Tailscale Serve | https://tailscale.com/kb/1242/tailscale-serve |
| MagicDNS | https://tailscale.com/kb/1081/magicdns |
| Release process | [docs/release.md](docs/release.md) |

## License

MIT. See [LICENSE](LICENSE).
