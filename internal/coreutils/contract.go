package coreutils

import (
	"context"
	"io"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

// Process represents a virtual process visible to ps, kill, and /proc hooks.
type Process struct {
	PID     int
	PPID    int
	UID     uint32
	User    string
	TTY     string
	State   string
	Start   time.Time
	Command string
}

// ProcessManager abstracts virtual process listing and signal delivery.
type ProcessManager interface {
	List(ctx context.Context) ([]Process, error)
	Kill(ctx context.Context, pid int, signal int) error
}

// Socket represents a virtual network socket visible to ss/netstat and /proc/net hooks.
type Socket struct {
	Proto      string
	LocalAddr  string
	RemoteAddr string
	State      string
	PID        int
	Program    string
}

// SocketLister abstracts virtual network socket listing.
type SocketLister interface {
	ListSockets(ctx context.Context) ([]Socket, error)
}

// ExecContext supplies sandboxed I/O, VFS, and session state to a builtin command.
type ExecContext struct {
	FS       vfs.FileSystem
	Procs    ProcessManager
	Sockets  SocketLister
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	Cwd      string
	SetCwd   func(dir string)
	Env      map[string]string
	SetEnv   func(key, value string)
	UnsetEnv func(key string)
	UID      uint32
	GID      uint32
	User     string
	Hostname string
	History  []string
	Now      func() time.Time
}

var builtinRegistry = map[string]builtinFunc{
	// Navigation & metadata
	"ls":    cmdLs,
	"cd":    cmdCd,
	"pwd":   cmdPwd,
	"stat":  cmdStat,
	"find":  cmdFind,
	"chmod": cmdChmod,
	"chown": cmdChown,

	// Text & binary forensics
	"cat":     cmdCat,
	"head":    cmdHead,
	"tail":    cmdTail,
	"grep":    cmdGrep,
	"sort":    cmdSort,
	"uniq":    cmdUniq,
	"cut":     cmdCut,
	"wc":      cmdWc,
	"strings": cmdStrings,
	"xxd":     cmdXxd,
	"base64":  cmdBase64,

	// Process & session
	"ps":      cmdPs,
	"ss":      cmdSs,
	"netstat": cmdNetstat,
	"kill":    cmdKill,
	"env":     cmdEnv,
	"id":      cmdID,
	"whoami":  cmdWhoami,
	"date":    cmdDate,
	"history": cmdHistory,
}

// DispatchBuiltin executes a curated POSIX forensics builtin by name.
// Returns (exitCode, true) if name is a recognized builtin, or (0, false) otherwise.
func DispatchBuiltin(ctx context.Context, execCtx *ExecContext, name string, args []string) (int, bool) {
	fn, ok := builtinRegistry[name]
	if !ok {
		return 0, false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	return fn(ctx, safeExecContext(execCtx), args), true
}
