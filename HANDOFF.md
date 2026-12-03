# Echoes of the Drowned — Engineering Handoff

## Goal

Complete the browser based Linux forensics puzzle game described in `AGENTS.md`. Preserve its canonical VFS interfaces and sandbox guardrails. Use the current checkout as the starting point; it contains uncommitted implementation work.

## Current checkout

- Dependencies are declared in `go.mod`; recent shell integration required `golang.org/x/sys` and `golang.org/x/term`, now in `go.mod`/`go.sum`.
- `worlds/act1.yaml` and the seed contracts exist.
- Implementations are present for VFS, all listed coreutils, WebSocket server, browser client, shell runner, and server entrypoint.
- `cmd/server/main.go` loads the world manifest and creates a new VFS session for each WebSocket connection.
- Latest local verification: `go test -race ./...` passes. This is only a build/test baseline, not evidence the full game flow works.
- Current working tree contains uncommitted changes. Do not discard them. Review `git status` and inspect before editing.

## Priority 1 — Audit and test the VFS

`internal/vfs/` currently has no test files. Add table driven tests for each required operation and cover:

- YAML decoding, defaults, invalid manifests, octal modes, base64 content, symlinks, dynamic nodes, processes and hooks.
- `Stat` vs `Lstat`, defensive-copy behavior for inode fields/content/children, sorted `ReadDir`, missing paths, permissions, and context cancellation.
- Absolute and relative paths, `..` clamping at `/`, symlink traversal, dangling links, and loops at the configured depth limit.
- `Open` read/write/create/truncate/append behavior, read-only nodes, directories, and quota accounting at and beyond 1 MiB.
- `Mkdir`, `Chmod`, `Chown`, `Remove`, snapshots, concurrent independent sessions, and snapshot restoration/serialization behavior.
- Dynamic `/proc` entries and narrative hooks, including process kill effects and hook firing.

Review `internal/vfs/fs.go` and `loader.go` against these cases; fix any behavior the tests expose. In particular, inspect for pointer sharing, overlay accounting errors, invalid path normalization, and race conditions.

## Priority 2 — Harden and complete the shell

Review `internal/shell/runner.go` against the product contract and add integration tests using a test world and fake input/output streams.

- Verify commands execute exclusively against the virtual filesystem. No host filesystem or process execution APIs may be used in `internal/shell/`.
- Fix stream handling: stderr is currently directed to the same writer as stdout; preserve distinct terminal streams or document and test the framing policy. Ensure truncation works across every execution route and emits one clean marker.
- Preserve session state across commands: current working directory is being carried forward, but environment variables, `cd` state, identity, command history and process manager integration need end-to-end verification.
- Ensure relative paths in redirections resolve against the shell's virtual working directory and all paths remain rooted in `/`.
- Check `ExecHandlers` behavior for curated builtins vs unsupported commands. Confirm no external command can escape to the host OS. Test exit statuses, pipelines, redirects, quoting, syntax errors, EOF, `exit`, context timeout and cancellation.
- The current `lineReader` reads one byte at a time; consider buffered reads while preserving bytes across lines and CRLF behavior.
- Confirm the promised 2-second limit applies to a whole pipeline and background jobs cannot outlive a session or write after disconnect.
- Add tests for concurrent sessions, output limits, command state persistence, redirections, and cancellation.

## Priority 3 — Finish end-to-end application wiring

- Remove the stale `(reserved for shell integration)` help text from the `-world` flag.
- Check world-load error handling and startup from documented working directories.
- Exercise WebSocket connection, input, output, resize frames, disconnect, rate limiting, cancellation and shutdown through the actual `shell.SessionRunner`.
- Confirm the browser `xterm.js` client protocol matches `internal/server/server.go` frame types, reconnect/error handling and resize behavior.
- Verify the full Act 1 puzzle is solvable through the browser, including `/proc`, process kill hooks, file permissions, and relay key recovery.
- Add a concise run/build guide if no existing README covers prerequisites and launch instructions.

## Priority 4 — Verify coreutils details

Coreutils implementations and tests exist under `internal/coreutils/`. Review all 25 command implementations for required flags, exit codes, standard stderr wording, context handling, symlink semantics, file vs directory behavior, and zero host filesystem/process access. Add table-driven edge cases for any untested flags or errors. Check consistency between error mapping and `vfs.Err*` sentinels.

## Project constraints

- Follow `AGENTS.md`; do not change canonical interfaces without coordination.
- Keep the VFS immutable base world defensive-copy safe and enforce virtual-root path resolution, symlink depth 8, 1 MiB session diff quota, 2 second command timeout, and 256 KiB output caps.
- No third party dependencies beyond those allowed in `AGENTS.md` without approval.
- Before declaring implementation complete, run `go test -race ./...` and report actual results. Also review `git diff` and `git status` so no work is silently omitted.

## Suggested sequence

1. Inspect the uncommitted diff and fix obvious integration/security defects.
2. Build comprehensive VFS tests and correct VFS behavior.
3. Build shell integration tests and correct shell/session behavior.
4. Run end-to-end server/client checks and validate the Act 1 solve path.
5. Audit every builtin and guardrail, run `go test -race ./...`, and summarize remaining known gaps.
