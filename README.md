# Echoes of the Drowned

Browser-based Linux Cyber Incident Response & Digital Forensics (DFIR) Simulator powered by a pure-Go Copy-on-Write Virtual Filesystem (VFS) and restricted `mvdan.cc/sh/v3/interp` shell, streamed over WebSockets to an `xterm.js` Incident Console.

## Prerequisites

- Go `1.22+` (module uses pure Go with zero CGO dependencies)
- Modern web browser (loads `xterm.js` `5.3.0` and `xterm-addon-fit` `0.8.0`)

## Quick Start

Run from the repository root to load all scenarios from `worlds/`:

```bash
go run ./cmd/server -addr :8080 -worlds worlds -web web
```

Or launch a single scenario manifest directly:

```bash
go run ./cmd/server -addr :8080 -world worlds/act1.yaml -web web
```

Then open `http://localhost:8080` in your browser.

### Flags

| Flag | Default | Description |
| :--- | :--- | :--- |
| `-addr` | `:8080` | HTTP & WebSocket listen address |
| `-worlds` | `worlds` | Directory containing YAML scenario manifests |
| `-world` | `""` | Optional path to a single YAML scenario manifest (overrides `-worlds`) |
| `-web` | `web` | Path to static web assets directory |

### HTTP & WebSocket Endpoints

- `GET /ws?scenario=<id>` — Interactive PTY WebSocket stream (`session`, `output`, `error`, `status` frames).
- `GET /api/scenarios` — Lists available incident drills with briefings, progressive hints, and report fields (never exposes grading answers).
- `POST /api/evaluate` — Grades submitted incident report indicators plus live session containment state (`required_killed_pids`, `protected_pids`, `required_removed_paths`).

## Architecture

- `cmd/server/` — HTTP/WebSocket entrypoint loading scenario manifests, `ScenarioCatalogRunner`, and static `web/` assets.
- `internal/vfs/` — Immutable YAML base world loader (`BaseWorld`), per-session Copy-on-Write overlay (`SessionFS`), dynamic `/proc` nodes, virtual socket tables, supplementary `/etc/group` permission checks, `HookID` triggers, `1 MiB` session diff quota, and automated drill evaluation (`EvaluateReport`).
- `internal/shell/` — Restricted `mvdan.cc/sh/v3/interp` session runner and `ScenarioCatalogRunner` routing all file, stat, glob, access, socket, and builtin execution strictly through `vfs.FileSystem` with `2s` pipeline timeouts and `256 KiB` stream truncation.
- `internal/coreutils/` — 27 pure-Go POSIX forensics builtins (`ls`, `cd`, `pwd`, `stat`, `find`, `chmod`, `chown`, `cat`, `head`, `tail`, `grep`, `sort`, `uniq`, `cut`, `wc`, `strings`, `xxd`, `base64`, `ps`, `ss`, `netstat`, `kill`, `env`, `id`, `whoami`, `date`, `history`).
- `internal/server/` — WebSocket session lifecycle, `/api/scenarios` & `/api/evaluate` handlers, JSON frame transport, and per-session token-bucket input rate limiter.
- `web/` — Incident Console & `xterm.js` frontend with scenario switcher, host reset, mission brief, progressive hints, tools cheat sheet, and incident report debrief.
- `worlds/act1.yaml` — *Drill 1: Live Process & Network/Exfil Triage* (`act1-abyssal-relay`).
- `worlds/drill2-auth-log.yaml` — *Drill 2: Auth Log Triage (Brute Force)* (`drill2-auth-log`).

## Sandbox & Security Guardrails

- **Zero Host OS Access:** `internal/vfs`, `internal/shell`, and `internal/coreutils` never invoke `os/exec` or host filesystem operations (`os.Open`, `os.ReadFile`, `os.Stat`, `filepath.Walk`).
- **Path & Symlink Containment:** All paths normalize strictly inside virtual `/`; symlink resolution caps at depth `8` (`vfs.ErrSymlinkLoop`).
- **Resource Bounds:** `2s` per-pipeline execution timeout, `1 MiB` total CoW overlay diff cap per session (`vfs.ErrQuotaExceeded`), `256 KiB` output stream truncation, `64 KiB` `/api/evaluate` request cap, and per-session WebSocket input token-bucket throttling.

## Testing

Run the full race-enabled test suite across all packages:

```bash
go test -race -count=1 ./...
```
