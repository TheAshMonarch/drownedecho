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
- **VFS & Shell (`feat/vfs-shell-engine`):** Owns `internal/vfs/` and `internal/shell/`.
- **Coreutils (`feat/forensics-coreutils`):** Owns `internal/coreutils/`.
- **Server & UI (`feat/ws-terminal-ui`):** Owns `internal/server/`, `cmd/server/`, and `web/`.
