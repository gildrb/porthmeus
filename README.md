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
- `porthmeus url [port]`: print the HTTPS URLs Tailscale Serve forwards to loopback ports, only that local port's with `port`; exit 1 when none. An agent reuses a published URL instead of starting a second Porthmeus (`~/.agents/skills/porthmeus`)
- `--target http://127.0.0.1:8080`: serve an explicit loopback URL instead of discovery
- `--https 8443`: choose the HTTPS port of the app's route (default: its local port)
- `--timeout 5m`: discovery deadline (default: 30s)
- `--tailscale-cli path`: `tailscale` CLI for machines without a tailscaled local socket
- `--ignore 4774,9229`: ports discovery never selects as the app, also read from `PORTHMEUS_IGNORE`. A plugin's helper server (an MCP endpoint, an inspector) answers `GET /` too and can bind before the app, so the app's port is the one the list leaves behind. Ignored ports are still published as their own URLs

## Dashboard

```sh
porthmeus dashboard  # list every listening server your user owns
```

Each row shows its Porthmeus URL, working directory, and command. `x` stops the row, `x` again offers a force-kill, `r` refreshes, `q` quits.

## Security

- Everything binds to 127.0.0.1. Only Tailscale exposes HTTPS: Serve, never Funnel, under your tailnet access rules.
- Host and Origin must match the route, or the request gets 403.
- Each invocation owns only its own Serve route; exit removes exactly it. `tailscale serve reset` is never run.
- Certificate names are public in Certificate Transparency logs; the site is not.

## Setup

- Tailscale signed in on both devices, with MagicDNS, HTTPS certificates, and access rules for the port.
- Linux, once: `sudo tailscale set --operator="$USER"`

## Limitations

- Not a daemon: use a persistent terminal to survive an SSH disconnect; a hard kill can leave child processes alive.
- Tailscale 1.106 and later reserves the whole Serve config for root while it holds a path or Unix-socket route, another service's included. Porthmeus then publishes its route without those routes and names them on stderr; the service that owns them restores them.

## References

| Subject | Where |
| --- | --- |
| Tailscale Serve | https://tailscale.com/kb/1242/tailscale-serve |
| MagicDNS | https://tailscale.com/kb/1081/magicdns |
| Release process | [docs/release.md](docs/release.md) |

## License

MIT. See [LICENSE](LICENSE).
