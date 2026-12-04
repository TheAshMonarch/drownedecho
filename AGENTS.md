# AGENTS.md — Terminal Cybersecurity Puzzle Game

## Project Overview
Browser-based Linux forensics puzzle game (*Echoes of the Drowned*) powered by a pure-Go Copy-on-Write Virtual Filesystem (VFS) and `mvdan.cc/sh/v3/interp`, streamed to an `xterm.js` frontend over WebSockets.

## Architecture & Directory Layout
- `cmd/server/` — Application entrypoint wiring `vfs`, `shell`, `coreutils`, `server`, and `worlds/`.
- `internal/vfs/` — Immutable base world loader + per-session Copy-on-Write (CoW) diff overlay and dynamic `/proc` / narrative hooks.
- `internal/shell/` — `mvdan.cc/sh/v3/interp` runner, `OpenHandler`, `ExecHandlers`, timeouts, and stream caps.
- `internal/coreutils/` — Pure-Go POSIX forensics builtins (`ls`, `cd`, `pwd`, `stat`, `find`, `chmod`, `chown`, `cat`, `head`, `tail`, `grep`, `sort`, `uniq`, `cut`, `wc`, `strings`, `xxd`, `base64`, `ps`, `kill`, `env`, `id`, `whoami`, `date`, `history`).
- `internal/server/` — WebSocket session lifecycle, token-bucket rate limiter, and `xterm.js` PTY frame transport.
- `web/` — Minimal `xterm.js` terminal client.
- `worlds/` — Declarative YAML/JSON world manifests (Act 1 network topology, inodes, timestamps, and puzzle artifacts).

## Canonical Go Interfaces (Do Not Alter Without Coordination)
Defined in `internal/vfs/vfs.go`:

```go
package vfs

type NodeType uint8

const (
	NodeFile NodeType = iota
	NodeDir
	NodeSymlink
	NodeDynamic
)

type Inode struct {
	ID       uint64
	Name     string
	Type     NodeType
	Mode     fs.FileMode
	UID      uint32
	GID      uint32
	ModTime  time.Time
	Content  []byte
	Target   string
	Children map[string]*Inode
	HookID   string
}

type FileSystem interface {
	Stat(ctx context.Context, path string) (*Inode, error)
	Lstat(ctx context.Context, path string) (*Inode, error)
	ReadDir(ctx context.Context, path string) ([]*Inode, error)
	Open(ctx context.Context, path string, flags int, perm fs.FileMode) (io.ReadWriteCloser, error)
	Mkdir(ctx context.Context, path string, perm fs.FileMode) error
	Chmod(ctx context.Context, path string, mode fs.FileMode) error
	Chown(ctx context.Context, path string, uid, gid uint32) error
	Remove(ctx context.Context, path string) error
	Snapshot() ([]byte, error)
}
```

Cross-package contracts are also seeded in:
- `internal/vfs/manifest.go` — YAML world manifest schema matching `worlds/act1.yaml`.
- `internal/coreutils/contract.go` — `ExecContext`, `ProcessManager`, and `DispatchBuiltin`.
- `internal/server/contract.go` — `SessionRunner` and `PtySize`.

## Hard Security & Sandbox Guardrails
1. **Zero Host OS Access:** NEVER import or call `os.Open`, `os.ReadFile`, `os.Stat`, `os/exec`, or `filepath.Walk` on the host filesystem inside `internal/vfs`, `internal/shell`, or `internal/coreutils`. Every path operation must resolve through `vfs.FileSystem` using `path.Clean`.
2. **Path Traversal Protection:** Resolve `..` and symlinks strictly inside the virtual root `/`. Prevent symlink loops (max symlink depth: 8, returning `vfs.ErrSymlinkLoop`).
3. **Resource Caps:**
   - Every shell pipeline execution must enforce `context.WithTimeout` (default `2s`).
   - Session CoW overlay writes must enforce a `1MB` total diff cap per session (returning `vfs.ErrQuotaExceeded`).
   - Command stdout/stderr buffers must truncate cleanly at `256KB`.
4. **POSIX Authenticity:** Builtins must return realistic Linux exit codes (`0` success, `1` no match/minor error, `2` invalid flag/usage) and standard stderr messages (`No such file or directory`, `Permission denied`, `Is a directory`, `Not a directory`).
5. **CoW Immutability:** `Stat`, `Lstat`, and `ReadDir` must never expose mutable pointers into the shared immutable base world; return defensive copies for CoW-safe inspection.

## Coding & Verification Standards
- Use standard library + `mvdan.cc/sh/v3` + `gopkg.in/yaml.v3` + `github.com/coder/websocket` only; ask before adding third-party dependencies.
- Every builtin and VFS operation requires table-driven unit tests (`*_test.go`).
- Before finishing any task, run `go test -race ./...` and ensure zero failures.

## Parallel Worktree Package Ownership
- **VFS & Shell (`feat/vfs-shell-engine`):** Owns `internal/vfs/` and `internal/shell/` (default implementer: `gemini-4-carbon`; reviewer: `gpt-6-luna`).
- **Coreutils (`feat/forensics-coreutils`):** Owns `internal/coreutils/` (default implementer: `gpt-6-luna`; reviewer: `gemini-4-carbon`).
- **Server & UI (`feat/ws-terminal-ui`):** Owns `internal/server/`, `cmd/server/`, and `web/` (default implementer: `gpt-6-luna`; reviewer: `gemini-4-carbon`).

## Multi-Model Manager & Worker Orchestration

### Operating Mode: Strict Engineering Manager
When running as the top-level thread on any multi-file feature, refactor, or audit, act **strictly as the Engineering Manager / Coordinator** — not an individual contributor.

1. **Delegate Real Work:** Do not write feature modules, large test suites, or multi-file refactors directly in the main thread. Decompose work and dispatch it via `delegate_task`.
2. **Call `orchestrator_capabilities` First:** Call `orchestrator_capabilities` once at the start of the thread before the first `delegate_task` to confirm active providers, model IDs, and option schemas.
3. **Never Poll Running Delegates:** Launch parallel tasks with `mode: "async"` and follow their wakeup flow. Never poll with `task_status` loops, `sleep`, or timers. Use `task_cancel` immediately if a task is superseded.
4. **Trivial Glue Exception (Avoid Spin-Up Overhead):** Spawning an isolated worktree agent takes ~30–60s of overhead. Do **not** spawn a delegate for <=5-line merge glue, import cleanups, typos, or single-flag string tweaks — fix trivial glue inline, and delegate all substantive coding, debugging, and test authoring.

### Approved Model Roster & Routing Policy
Route tasks primarily across **Orchestrator (Argon)**, **Gemini 4 Carbon**, and **GPT-6 Luna**, matching each model to what it does best:

| Role | Human Name | `providerInstanceId` | `model` | Recommended `options` | When to Use |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **Coordinator / Sub-Orchestrator** | Orchestrator (Argon) | `antigravity` | `gemini-pro-orchestrator-argon` | `{}` | Top-level thread manager; task decomposition, contract planning, dependency sequencing, merge coordination, or managing multi-step sub-epics. |
| **Deep Systems & Adversarial Review** | Gemini 4 Carbon | `antigravity` | `gemini-4-carbon` | `{"thought_level": "high"}` | Complex concurrency, VFS/shell security & sandbox boundaries, subtle `mvdan.cc/sh` internals, Phase 0 interface design, and reviewing `gpt-6-luna` diffs. |
| **Fast Implementation & Test Suites** | GPT-6 Luna | `codex` | `gpt-6-luna` | `{"reasoningEffort": "medium"}` (`"high"` for harder slices) | High-throughput parallel implementation of well-scoped packages (`coreutils`, `server`, `web`), CLI/WS wiring, table-driven tests, and reviewing `gemini-4-carbon` diffs. |

#### `delegate_task` Target Templates
```json
// Deep Systems / Security / Hard Debugging (Gemini 4 Carbon)
{
  "providerInstanceId": "antigravity",
  "model": "gemini-4-carbon",
  "options": { "thought_level": "high" }
}

// High-Throughput Feature & Test Implementation (GPT-6 Luna)
{
  "providerInstanceId": "codex",
  "model": "gpt-6-luna",
  "options": { "reasoningEffort": "medium" }
}

// Sub-Orchestration / Planning (Orchestrator Argon)
{
  "providerInstanceId": "antigravity",
  "model": "gemini-pro-orchestrator-argon"
}
```

#### Quota & Availability Guardrail
- If one of the three models hits a rate/quota limit or provider error, **do not stall or retry in a loop**. Reassign the pending slice to the remaining healthy model in the trio (`gemini-4-carbon` <-> `gpt-6-luna`) and note the switch briefly to the user.

### Staged Execution Workflow

1. **Phase 0 — Freeze Shared Contracts Before Fan-Out:**
   - Parallel worktree workers cannot see each other's uncommitted edits. Commit shared interfaces/schemas (`internal/vfs/vfs.go`, `manifest.go`, `contract.go`) to the base branch **first** (via a single fast `role: "design"` task on `gemini-4-carbon` if new contracts are needed).
   - Treat committed contract files as **read-only** for all downstream workers unless coordinated through the manager.
2. **Phase 1 — Parallel Worktree Implementation:**
   - Fan out independent slices simultaneously (`mode: "async"`, `isolation: "worktree"`, `role: "implementation"`).
   - Every worker brief must explicitly state `YOUR SCOPE` (owned directories/files), `DO NOT MODIFY` (shared contracts and sibling directories), and `ACCEPTANCE CRITERIA` (exact `go test -race` commands + clean commit on its worktree branch).
   - Start critical-path slices (`internal/vfs`, `internal/shell`) immediately on `gemini-4-carbon` while fanning out independent packages (`internal/coreutils`, `internal/server`, `cmd/server`, `web/`, docs) concurrently to `gpt-6-luna` so nothing queues up at the tail end.
3. **Phase 2 — Cross-Model Verification (`review` / `test`):**
   - Never let an author model self-certify non-trivial code: review `gpt-6-luna` branches with `gemini-4-carbon`, and review `gemini-4-carbon` branches with `gpt-6-luna` (`role: "review"` or `role: "test"`).
   - Every re-check after fixes is a **new** `delegate_task` containing the brief, branch/diff, and prior findings (never `t3_thread_send` on a finished delegate).
   - Fix tiny review nits (1–5 lines) inline during merge; delegate substantive fixes back to a worker worktree.
4. **Phase 3 — Integration Merge & Final Gate:**
   - Merge verified worktree branches onto the main checkout in dependency order.
   - Run `go vet ./...` and `go test -race ./...` across the integrated workspace (or dispatch an E2E verification task if cross-package wiring changed), and inspect `git status` / `git diff` before reporting completion.
