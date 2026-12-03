# Echoes of the Drowned

Browser-based Linux forensics puzzle game powered by a pure-Go Copy-on-Write Virtual Filesystem (VFS) and restricted `mvdan.cc/sh/v3/interp` shell, streamed over WebSockets to an `xterm.js` terminal client.

## Prerequisites

- Go `1.22+` (module uses pure Go with zero CGO dependencies)
- Modern web browser (loads `xterm.js` `5.3.0` and `xterm-addon-fit` `0.8.0`)

## Quick Start

Run from the repository root:

```bash
go run ./cmd/server -addr :8080 -world worlds/act1.yaml -web web
```

Then open `http://localhost:8080` in your browser.

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-addr` | `:8080` | HTTP & WebSocket listen address |
| `-world` | `worlds/act1.yaml` | Path to declarative YAML world manifest |
| `-web` | `web` | Path to static web terminal assets directory |

## Architecture

- `cmd/server/` — HTTP/WebSocket entrypoint wiring the base world manifest, shell session factory, and static `web/` assets.
- `internal/vfs/` — Immutable YAML base world loader (`BaseWorld`) and per-session Copy-on-Write overlay (`SessionFS`) with dynamic `/proc` nodes, `HookID` triggers, and `1 MiB` session diff quota.
- `internal/shell/` — Restricted `mvdan.cc/sh/v3/interp` session runner routing all file, stat, glob, access, and builtin execution strictly through `vfs.FileSystem` with `2s` pipeline timeouts and `256 KiB` stream truncation.
- `internal/coreutils/` — 25 pure-Go POSIX forensics builtins (`ls`, `cd`, `pwd`, `stat`, `find`, `chmod`, `chown`, `cat`, `head`, `tail`, `grep`, `sort`, `uniq`, `cut`, `wc`, `strings`, `xxd`, `base64`, `ps`, `kill`, `env`, `id`, `whoami`, `date`, `history`).
- `internal/server/` — WebSocket session lifecycle, JSON frame transport (`input`, `resize`, `output`, `error`, `status`), and per-session token-bucket input rate limiter.
- `web/` — Deep-sea themed `xterm.js` frontend with fit/resize handling and auto-reconnect.
- `worlds/act1.yaml` — *Act 1: Abyssal Relay Node 01* forensics scenario.

## Sandbox & Security Guardrails

- **Zero Host OS Access:** `internal/vfs`, `internal/shell`, and `internal/coreutils` never invoke `os/exec` or host filesystem operations (`os.Open`, `os.ReadFile`, `os.Stat`, `filepath.Walk`).
- **Path & Symlink Containment:** All paths normalize strictly inside virtual `/`; symlink resolution caps at depth `8` (`vfs.ErrSymlinkLoop`).
- **Resource Bounds:** `2s` per-pipeline execution timeout, `1 MiB` total CoW overlay diff cap per session (`vfs.ErrQuotaExceeded`), `256 KiB` output stream truncation, and per-session WebSocket input token-bucket throttling.

## Testing

Run the full race-enabled test suite across all packages:

```bash
go test -race -count=1 ./...
```
