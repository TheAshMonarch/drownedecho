# Echoes of the Drowned — Engineering Handoff (Completed)

## Status Summary

All four priorities from the engineering handoff have been completed, audited, and verified with `go test -race -count=1 ./...` across every package in the repository:

- **`internal/vfs/` (Priority 1 — Completed):**
  - Added comprehensive table-driven tests in `internal/vfs/vfs_test.go` (`1,136` lines) covering YAML decoding, `worlds/act1.yaml`, defaults, invalid manifests, `1777` sticky mode, `Stat` vs `Lstat`, shallow defensive-copy isolation, sorted `ReadDir`, actor UID `1000` vs root UID `0` permission checks, context cancellation, `..` root clamping, intermediate/relative/dangling symlinks, `MaxSymlinkDepth = 8` loop protection, `Open` read/write/offset-0 overwrite/`O_TRUNC`/`O_APPEND`/`O_CREATE`/`O_EXCL`, exact `1 MiB` CoW overlay quota accounting, `Mkdir`/`Chmod`/`Chown`/`Remove`/`Snapshot`, `/proc/uptime`, `/proc/412/cmdline`, `Kill` + `stop_exfil` hook firing, and multi-session `-race` concurrency.
  - Fixed drift-prone delta quota math with exact overlay + pending-handle byte accounting, fixed `O_WRONLY`/`O_RDWR` offset-0 overwrite vs `O_APPEND`, fixed `O_CREATE` through dangling symlinks, and made `cloneInode` shallowly defensive-copy `Children` without `O(tree)` recursion.
- **`internal/shell/` (Priority 2 — Completed):**
  - Eliminated host OS escape paths in `internal/shell/runner.go` (zero `os`, `os/exec`, or `path/filepath` imports; `ExecHandlers` never invokes `DefaultExecHandler`; `OpenHandler`, `StatHandler`, `ReadDirHandler2`, `AccessHandler`, `CallHandler`, and `ProcSubstHandler` all route strictly through `vfs.FileSystem` or fail safely in-sandbox).
  - Preserved persistent session state (`Cwd`, `PWD`/`OLDPWD`, `export`/`unset` env vars, command `history`, world `UID`/`GID`/`User`/`Hostname`/`MOTD`, and `vfs.SessionFS` `ProcessManager` integration) across commands.
  - Added buffered `terminalLineReader` handling LF, CR (`xterm.js` Enter), CRLF without double prompts, UTF-8 Backspace, `Ctrl-C`, `Ctrl-D`, ANSI CSI sequence skipping, and optional PTY echo.
  - Enforced `2s` per-pipeline timeouts (`WaitBackground` containment so background jobs cannot outlive a command or session) and independent concurrency-safe `256 KiB` stream truncation caps with a single `[output truncated]` marker.
- **`cmd/server/`, `internal/server/`, `web/`, `README.md` (Priority 3 — Completed):**
  - Wired `cmd/server/main.go` to `shell.NewWorldSessionRunner(base)` with clean `-addr`, `-world`, and `-web` flags and startup validation.
  - Fixed WebSocket session closure in `internal/server/server.go` so shell `exit` / `EOF` immediately sends `{"type":"status","data":"closed"}` and closes the WebSocket cleanly without waiting for another client frame.
  - Hardened `web/app.js` resize/status handling and added `cmd/server/main_test.go` (end-to-end HTTP static asset check + full Act 1 solve over live WebSockets + rate-limit and `Shutdown` tests) and `README.md`.
- **`internal/coreutils/` (Priority 4 — Completed):**
  - Audited and formatted all 25 POSIX forensics builtins; enforced actor `UID`/`GID` permission checks, `/etc/passwd` and `/etc/group` name/supplementary-group resolution, GNU `grep` exit code `2` on file errors, consistent invalid-option diagnostics (exit `2`), and chunked context cancellation checks (`ctx.Err()`).
