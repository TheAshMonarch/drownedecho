// Package shell connects the restricted interpreter to a session VFS and the
// curated forensics builtins.
package shell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/coreutils"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/server"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

const streamLimit = 256 << 10

// SessionRunner supplies a fresh isolated filesystem and identity for each
// connection. The factory must return a new session on every invocation.
type SessionRunner struct {
	NewFS func(sessionID string) vfs.FileSystem
}

// Run implements server.SessionRunner. Input is line buffered so terminal
// clients can send commands over the WebSocket stream without host PTY access.
func (sr SessionRunner) Run(ctx context.Context, sessionID string, in io.Reader, out io.Writer, _ <-chan server.PtySize) error {
	if sr.NewFS == nil {
		return errors.New("shell: missing filesystem factory")
	}
	fs := sr.NewFS(sessionID)
	if fs == nil {
		return errors.New("shell: filesystem factory returned nil")
	}
	if _, err := io.WriteString(out, "Echoes of the Drowned — terminal link established\r\n$ "); err != nil {
		return err
	}
	reader := newLineReader(in)
	var history []string
	cwd := "/"
	env := map[string]string{"PATH": "/bin", "HOME": "/root"}
	for {
		line, err := reader.ReadLine()
		if len(line) != 0 {
			line = strings.TrimSpace(line)
			if line == "exit" {
				return nil
			}
			if line != "" {
				history = append(history, line)
				var e error
				cwd, e = sr.runLine(ctx, fs, line, history, cwd, env, out)
				if e != nil && ctx.Err() != nil {
					return ctx.Err()
				}
				if _, e := io.WriteString(out, "$ "); e != nil {
					return e
				}
			}
		}
		if err != nil {
			if err == io.EOF {
				return nil
			}
			return err
		}
	}
}

func (sr SessionRunner) runLine(parent context.Context, fs vfs.FileSystem, line string, history []string, cwd string, env map[string]string, out io.Writer) (string, error) {
	ctx, cancel := context.WithTimeout(parent, 2*time.Second)
	defer cancel()
	stdout, stderr := &cappedWriter{w: out}, &cappedWriter{w: out}
	state := &coreutils.ExecContext{FS: fs, Stdin: strings.NewReader(""), Stdout: stdout, Stderr: stderr, Cwd: cwd, Env: env, User: "root", Hostname: "abyssal-relay", History: history, Now: time.Now}
	parser := syntax.NewParser()
	prog, err := parser.Parse(strings.NewReader(line), "terminal")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "sh: syntax error: %v\n", err)
		return cwd, err
	}
	r, err := interp.New(
		interp.Env(expand.ListEnviron("PATH=/bin", "HOME=/root")),
		interp.StdIO(strings.NewReader(""), stdout, stderr),
		interp.Dir(cwd),
		interp.OpenHandler(func(_ context.Context, p string, flags int, mode os.FileMode) (io.ReadWriteCloser, error) {
			return fs.Open(ctx, path.Clean(p), flags, mode)
		}),
		interp.ExecHandlers(func(next interp.ExecHandlerFunc) interp.ExecHandlerFunc {
			return func(c context.Context, args []string) error {
				ec := interp.HandlerCtx(c)
				state.Cwd = ec.Dir
				state.Stdin = ec.Stdin
				state.Stdout = ec.Stdout
				state.Stderr = ec.Stderr
				if code, ok := coreutils.DispatchBuiltin(c, state, args[0], args[1:]); ok {
					if code != 0 {
						return interp.NewExitStatus(uint8(code))
					}
					return nil
				}
				return next(c, args)
			}
		}),
	)
	if err != nil {
		return cwd, err
	}
	err = r.Run(ctx, prog)
	return state.Cwd, err
}

type cappedWriter struct {
	w io.Writer
	n int
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	if w.n >= streamLimit {
		return len(p), nil
	}
	allowed := len(p)
	if allowed > streamLimit-w.n {
		allowed = streamLimit - w.n
	}
	n, err := w.w.Write(p[:allowed])
	w.n += n
	if err == nil && allowed < len(p) {
		_, err = io.WriteString(w.w, "\n[output truncated]\n")
		w.n = streamLimit
	}
	if err != nil {
		return n, err
	}
	return len(p), nil
}

type lineReader struct {
	r   io.Reader
	buf []byte
}

func newLineReader(r io.Reader) *lineReader { return &lineReader{r: r} }
func (r *lineReader) ReadLine() (string, error) {
	var b [1]byte
	for {
		n, e := r.r.Read(b[:])
		if n > 0 {
			if b[0] == '\n' {
				line := string(r.buf)
				r.buf = nil
				return line, nil
			}
			if b[0] != '\r' {
				r.buf = append(r.buf, b[0])
			}
		}
		if e != nil {
			s := string(r.buf)
			r.buf = nil
			return s, e
		}
	}
}
