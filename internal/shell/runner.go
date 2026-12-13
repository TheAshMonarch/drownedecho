// Package shell connects the restricted mvdan.cc/sh/v3 interpreter to a
// per-session VFS and the curated POSIX forensics builtins with zero host OS access.
package shell

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/coreutils"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/server"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
	"mvdan.cc/sh/v3/expand"
	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

const (
	streamLimit           = 256 << 10
	defaultCommandTimeout = 2 * time.Second
	truncationMarker      = "\n[output truncated]\n"
)

// processProvider matches *vfs.SessionFS without requiring callers using mock
// filesystems to implement process tables unless needed.
type processProvider interface {
	ListProcesses(ctx context.Context) ([]vfs.ProcessEntry, error)
	Kill(ctx context.Context, pid int, signal int) error
}

type vfsProcessAdapter struct {
	provider processProvider
}

func (a vfsProcessAdapter) List(ctx context.Context) ([]coreutils.Process, error) {
	entries, err := a.provider.ListProcesses(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]coreutils.Process, 0, len(entries))
	for _, e := range entries {
		out = append(out, coreutils.Process{
			PID:     e.PID,
			PPID:    e.PPID,
			UID:     e.UID,
			User:    e.User,
			TTY:     e.TTY,
			State:   e.State,
			Start:   e.StartTime,
			Command: e.Command,
		})
	}
	return out, nil
}

func (a vfsProcessAdapter) Kill(ctx context.Context, pid int, signal int) error {
	return a.provider.Kill(ctx, pid, signal)
}

// socketProvider matches *vfs.SessionFS without requiring callers using mock
// filesystems to implement socket tables unless needed.
type socketProvider interface {
	ListSockets(ctx context.Context) ([]vfs.SocketSpec, error)
}

type vfsSocketAdapter struct {
	provider socketProvider
}

func (a vfsSocketAdapter) ListSockets(ctx context.Context) ([]coreutils.Socket, error) {
	entries, err := a.provider.ListSockets(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]coreutils.Socket, 0, len(entries))
	for _, e := range entries {
		out = append(out, coreutils.Socket{
			Proto:      e.Proto,
			LocalAddr:  e.LocalAddr,
			RemoteAddr: e.RemoteAddr,
			State:      e.State,
			PID:        e.PID,
			Program:    e.Program,
		})
	}
	return out, nil
}

var (
	_ server.SessionRunner   = SessionRunner{}
	_ server.SessionRunner   = (*ScenarioCatalogRunner)(nil)
	_ server.ScenarioCatalog = (*ScenarioCatalogRunner)(nil)
)

// SessionRunner supplies a fresh isolated filesystem and identity for each
// connection. The factory must return a new session on every invocation.
//
// Stream policy: Run multiplexes command stdout and stderr onto the terminal
// output stream (matching PTY semantics for xterm.js), while applying an
// independent 256 KiB truncation cap to each stream per command line. Callers
// that want separate stdout and stderr streams can construct a Session directly
// via NewSession and call Session.Exec.
type SessionRunner struct {
	NewFS          func(sessionID string) vfs.FileSystem
	Meta           vfs.WorldMeta
	Echo           bool
	CommandTimeout time.Duration
	Now            func() time.Time
}

// NewWorldSessionRunner returns a SessionRunner configured from an immutable BaseWorld,
// creating an isolated CoW SessionFS with the world's default user, UID/GID, home
// directory, environment, MOTD, and interactive terminal echo enabled.
func NewWorldSessionRunner(base *vfs.BaseWorld) SessionRunner {
	var meta vfs.WorldMeta
	if base != nil {
		meta = base.Meta()
	}
	return SessionRunner{
		Meta: meta,
		Echo: true,
		NewFS: func(_ string) vfs.FileSystem {
			return vfs.NewSession(base, vfs.WithActor(meta.DefaultUID, meta.DefaultGID))
		},
	}
}

// ScenarioCatalogRunner serves multiple immutable BaseWorld scenarios, tracking active
// per-session filesystems so incident reports can be evaluated against live session state.
type ScenarioCatalogRunner struct {
	Echo           bool
	CommandTimeout time.Duration
	Now            func() time.Time

	defaultWorldID string
	ordered        []*vfs.BaseWorld
	worldsByID     map[string]*vfs.BaseWorld

	mu       sync.RWMutex
	sessions map[string]*vfs.SessionFS
}

// NewScenarioCatalog constructs a multi-scenario runner implementing both
// server.SessionRunner (defaulting to the first supplied world) and server.ScenarioCatalog.
func NewScenarioCatalog(worlds []*vfs.BaseWorld) (*ScenarioCatalogRunner, error) {
	if len(worlds) == 0 {
		return nil, errors.New("shell: scenario catalog requires at least one world")
	}
	worldsByID := make(map[string]*vfs.BaseWorld, len(worlds))
	ordered := make([]*vfs.BaseWorld, 0, len(worlds))
	for _, w := range worlds {
		if w == nil {
			return nil, errors.New("shell: nil world in scenario catalog")
		}
		meta := w.Meta()
		if strings.TrimSpace(meta.ID) == "" {
			return nil, errors.New("shell: world missing scenario id")
		}
		if _, exists := worldsByID[meta.ID]; exists {
			return nil, fmt.Errorf("shell: duplicate scenario id %q", meta.ID)
		}
		worldsByID[meta.ID] = w
		ordered = append(ordered, w)
	}

	sort.Slice(ordered, func(i, j int) bool {
		mi, mj := ordered[i].Meta(), ordered[j].Meta()
		if mi.Act != mj.Act {
			return mi.Act < mj.Act
		}
		return mi.ID < mj.ID
	})

	return &ScenarioCatalogRunner{
		Echo:           true,
		defaultWorldID: worlds[0].Meta().ID,
		ordered:        ordered,
		worldsByID:     worldsByID,
		sessions:       make(map[string]*vfs.SessionFS),
	}, nil
}

// ListScenarios returns scenario metadata ordered by Act then ID without exposing Evaluation answers.
func (c *ScenarioCatalogRunner) ListScenarios() []server.ScenarioInfo {
	if c == nil {
		return []server.ScenarioInfo{}
	}
	out := make([]server.ScenarioInfo, 0, len(c.ordered))
	for _, w := range c.ordered {
		meta := w.Meta()
		hints := make([]server.ScenarioHint, 0, len(meta.Hints))
		for _, h := range meta.Hints {
			hints = append(hints, server.ScenarioHint{
				Level: h.Level,
				Title: h.Title,
				Body:  h.Body,
			})
		}
		sort.SliceStable(hints, func(i, j int) bool {
			return hints[i].Level < hints[j].Level
		})

		fields := make([]server.ScenarioReportField, 0, len(meta.ReportFields))
		for _, rf := range meta.ReportFields {
			fields = append(fields, server.ScenarioReportField{
				ID:          rf.ID,
				Label:       rf.Label,
				Placeholder: rf.Placeholder,
				Kind:        rf.Kind,
			})
		}

		out = append(out, server.ScenarioInfo{
			ID:               meta.ID,
			Title:            meta.Title,
			Difficulty:       meta.Difficulty,
			Category:         meta.Category,
			EstimatedMinutes: meta.EstimatedMinutes,
			Brief:            meta.Brief,
			Hints:            hints,
			ReportFields:     fields,
		})
	}
	return out
}

// Run implements server.SessionRunner by launching an interactive session in the first world.
func (c *ScenarioCatalogRunner) Run(ctx context.Context, sessionID string, in io.Reader, out io.Writer, resizeCh <-chan server.PtySize) error {
	if c == nil {
		return errors.New("shell: nil scenario catalog")
	}
	return c.RunScenario(ctx, c.defaultWorldID, sessionID, in, out, resizeCh)
}

// RunScenario creates an isolated SessionFS for scenarioID, registers sessionID for active
// evaluation while running, and drives the interactive shell until disconnect or exit.
func (c *ScenarioCatalogRunner) RunScenario(ctx context.Context, scenarioID, sessionID string, in io.Reader, out io.Writer, resizeCh <-chan server.PtySize) error {
	if c == nil {
		return errors.New("shell: nil scenario catalog")
	}
	base, ok := c.worldsByID[scenarioID]
	if !ok {
		return fmt.Errorf("shell: unknown scenario %q: %w", scenarioID, vfs.ErrNotExist)
	}
	meta := base.Meta()
	opts := []vfs.SessionOption{vfs.WithActor(meta.DefaultUID, meta.DefaultGID)}
	if c.Now != nil {
		opts = append(opts, vfs.WithClock(c.Now))
	}
	sfs := vfs.NewSession(base, opts...)

	c.mu.Lock()
	c.sessions[sessionID] = sfs
	c.mu.Unlock()
	defer func() {
		c.mu.Lock()
		if c.sessions[sessionID] == sfs {
			delete(c.sessions, sessionID)
		}
		c.mu.Unlock()
	}()

	return runSessionStream(ctx, sfs, meta, c.Echo, c.CommandTimeout, c.Now, in, out, resizeCh)
}

// EvaluateSession grades submitted answers and containment actions against the active SessionFS for sessionID.
func (c *ScenarioCatalogRunner) EvaluateSession(ctx context.Context, sessionID string, answers map[string]string) (server.EvaluationResult, error) {
	if c == nil {
		return server.EvaluationResult{}, errors.New("shell: nil scenario catalog")
	}
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return server.EvaluationResult{}, err
		}
	}
	c.mu.RLock()
	sfs, ok := c.sessions[sessionID]
	c.mu.RUnlock()
	if !ok || sfs == nil {
		return server.EvaluationResult{}, fmt.Errorf("shell: session %q not found: %w", sessionID, vfs.ErrNotExist)
	}
	res, err := sfs.EvaluateReport(ctx, answers)
	if err != nil {
		return server.EvaluationResult{}, err
	}
	return toServerEvaluationResult(res), nil
}

func toServerEvaluationResult(res vfs.EvaluationResult) server.EvaluationResult {
	checks := make([]server.EvaluationCheck, len(res.Checks))
	for i, ch := range res.Checks {
		checks[i] = server.EvaluationCheck{
			ID:     ch.ID,
			Label:  ch.Label,
			Passed: ch.Passed,
			Detail: ch.Detail,
		}
	}
	collateral := make([]string, len(res.CollateralDamage))
	copy(collateral, res.CollateralDamage)
	return server.EvaluationResult{
		Passed:           res.Passed,
		Score:            res.Score,
		MaxScore:         res.MaxScore,
		Checks:           checks,
		CollateralDamage: collateral,
		Summary:          res.Summary,
	}
}

// Session holds persistent per-connection shell state (interpreter variables,
// working directory, command history, identity, and VFS).
type Session struct {
	fsys    vfs.FileSystem
	procs   coreutils.ProcessManager
	sockets coreutils.SocketLister
	meta    vfs.WorldMeta
	timeout time.Duration
	now     func() time.Time

	mu        sync.Mutex
	runner    *interp.Runner
	history   []string
	curStdout io.Writer
	curStderr io.Writer
}

// SessionConfig configures a single shell Session.
type SessionConfig struct {
	FS             vfs.FileSystem
	Procs          coreutils.ProcessManager
	Sockets        coreutils.SocketLister
	Meta           vfs.WorldMeta
	CommandTimeout time.Duration
	Now            func() time.Time
}

// NewSession constructs an isolated, sandboxed shell Session against cfg.FS.
func NewSession(cfg SessionConfig) (*Session, error) {
	if cfg.FS == nil {
		return nil, errors.New("shell: nil filesystem")
	}
	meta := cfg.Meta
	if meta.DefaultUser == "" {
		meta.DefaultUser = "investigator"
	}
	if meta.Hostname == "" {
		meta.Hostname = "abyssal-relay-01"
	}
	if meta.HomeDir == "" {
		if meta.DefaultUID == 0 {
			meta.HomeDir = "/root"
		} else {
			meta.HomeDir = "/home/" + meta.DefaultUser
		}
	}
	initialDir := cleanVirtual(meta.HomeDir)
	if info, err := cfg.FS.Stat(context.Background(), initialDir); err != nil || info.Type != vfs.NodeDir {
		initialDir = "/"
	}

	timeout := cfg.CommandTimeout
	if timeout <= 0 {
		timeout = defaultCommandTimeout
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	procs := cfg.Procs
	if procs == nil {
		if pp, ok := cfg.FS.(processProvider); ok {
			procs = vfsProcessAdapter{provider: pp}
		}
	}

	sockets := cfg.Sockets
	if sockets == nil {
		if sp, ok := cfg.FS.(socketProvider); ok {
			sockets = vfsSocketAdapter{provider: sp}
		}
	}

	s := &Session{
		fsys:      cfg.FS,
		procs:     procs,
		sockets:   sockets,
		meta:      meta,
		timeout:   timeout,
		now:       nowFn,
		curStdout: io.Discard,
		curStderr: io.Discard,
	}

	envPairs := buildInitialEnv(meta, initialDir)
	r, err := interp.New(
		interp.Env(expand.ListEnviron(envPairs...)),
		interp.Dir("/"),
		interp.StdIO(strings.NewReader(""), &dynamicWriter{get: func() io.Writer { return s.curStdout }}, &dynamicWriter{get: func() io.Writer { return s.curStderr }}),
		interp.CallHandler(s.callHandler),
		interp.OpenHandler(s.openHandler),
		interp.StatHandler(s.statHandler),
		interp.ReadDirHandler2(s.readDirHandler),
		interp.AccessHandler(s.accessHandler),
		interp.ProcSubstHandler(s.procSubstHandler),
		interp.ExecHandlers(s.execMiddleware),
	)
	if err != nil {
		return nil, err
	}
	// Set virtual initial directory before first Run/Reset so interp never calls host os.Stat on it.
	r.Dir = initialDir
	s.runner = r
	return s, nil
}

func buildInitialEnv(meta vfs.WorldMeta, initialDir string) []string {
	merged := map[string]string{
		"PATH":   "/bin:/usr/bin",
		"HOME":   cleanVirtual(meta.HomeDir),
		"USER":   meta.DefaultUser,
		"SHELL":  "/bin/sh",
		"TERM":   "xterm-256color",
		"PWD":    initialDir,
		"TMPDIR": "/tmp",
	}
	for k, v := range meta.Env {
		merged[k] = v
	}
	merged["PWD"] = initialDir
	keys := make([]string, 0, len(merged))
	for k := range merged {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, k+"="+merged[k])
	}
	return out
}

// Cwd returns the session's current virtual working directory.
func (s *Session) Cwd() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return cleanVirtual(s.runner.Dir)
}

// History returns a defensive copy of the session's command history.
func (s *Session) History() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]string, len(s.history))
	copy(out, s.history)
	return out
}

// Prompt formats the interactive shell prompt for the current user, host, and working directory.
func (s *Session) Prompt() string {
	cwd := s.Cwd()
	home := cleanVirtual(s.meta.HomeDir)
	displayDir := cwd
	if home != "/" && (cwd == home || strings.HasPrefix(cwd, home+"/")) {
		displayDir = "~" + strings.TrimPrefix(cwd, home)
	}
	sym := "$"
	if s.meta.DefaultUID == 0 {
		sym = "#"
	}
	return fmt.Sprintf("%s@%s:%s%s ", s.meta.DefaultUser, s.meta.Hostname, displayDir, sym)
}

// Exec parses and executes a single shell input line with a 2-second timeout
// (unless configured otherwise) and independent 256 KiB caps on stdout and stderr.
// It returns (exited=true, err) if the shell executed the `exit` builtin.
func (s *Session) Exec(parent context.Context, line string, stdout, stderr io.Writer) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return false, nil
	}
	s.history = append(s.history, trimmed)

	outCap := newCappedWriter(stdout, streamLimit)
	errCap := newCappedWriter(stderr, streamLimit)
	s.curStdout = outCap
	s.curStderr = errCap
	defer func() {
		s.curStdout = io.Discard
		s.curStderr = io.Discard
	}()

	parser := syntax.NewParser()
	prog, err := parser.Parse(strings.NewReader(line), "terminal")
	if err != nil {
		_, _ = fmt.Fprintf(errCap, "sh: syntax error: %v\n", err)
		return false, err
	}
	var unsupportedErr error
	syntax.Walk(prog, func(node syntax.Node) bool {
		if _, ok := node.(*syntax.ProcSubst); ok && unsupportedErr == nil {
			unsupportedErr = errors.New("process substitution disabled in sandbox")
			return false
		}
		return unsupportedErr == nil
	})
	if unsupportedErr != nil {
		_, _ = fmt.Fprintf(errCap, "sh: %v\n", unsupportedErr)
		return false, unsupportedErr
	}

	cmdCtx, cancel := context.WithTimeout(parent, s.timeout)
	defer cancel()

	// Bind background jobs to cmdCtx and wait for them so no background job can
	// outlive the 2-second command budget or write after disconnect.
	_ = interp.BackgroundContext(cmdCtx)(s.runner)

	var runErr error
	exitedByBuiltin := false
	for _, stmt := range prog.Stmts {
		runErr = s.runner.Run(cmdCtx, stmt)
		if cmdCtx.Err() != nil {
			break
		}
		if s.runner.Exited() {
			exitedByBuiltin = true
			break
		}
	}
	s.runner.WaitBackground()

	if errors.Is(cmdCtx.Err(), context.DeadlineExceeded) && parent.Err() == nil {
		_, _ = io.WriteString(errCap, "sh: command timed out (2s limit exceeded)\n")
		return false, cmdCtx.Err()
	}
	if exitedByBuiltin {
		return true, runErr
	}
	return false, runErr
}

// Run implements server.SessionRunner over an interactive or scripted stream.
func (sr SessionRunner) Run(ctx context.Context, sessionID string, in io.Reader, out io.Writer, resizeCh <-chan server.PtySize) error {
	if sr.NewFS == nil {
		return errors.New("shell: missing filesystem factory")
	}
	fsys := sr.NewFS(sessionID)
	if fsys == nil {
		return errors.New("shell: filesystem factory returned nil")
	}
	return runSessionStream(ctx, fsys, sr.Meta, sr.Echo, sr.CommandTimeout, sr.Now, in, out, resizeCh)
}

func runSessionStream(ctx context.Context, fsys vfs.FileSystem, meta vfs.WorldMeta, echo bool, commandTimeout time.Duration, now func() time.Time, in io.Reader, out io.Writer, resizeCh <-chan server.PtySize) error {
	sess, err := NewSession(SessionConfig{
		FS:             fsys,
		Meta:           meta,
		CommandTimeout: commandTimeout,
		Now:            now,
	})
	if err != nil {
		return err
	}

	runCtx, cancelRun := context.WithCancel(ctx)
	defer cancelRun()

	// Drain resize events asynchronously so terminal resizes never block the server.
	if resizeCh != nil {
		go func() {
			for {
				select {
				case <-runCtx.Done():
					return
				case _, ok := <-resizeCh:
					if !ok {
						return
					}
				}
			}
		}()
	}

	safeOut := &syncWriter{w: out}
	banner := strings.TrimRight(meta.MOTD, "\r\n")
	if banner == "" {
		banner = "Echoes of the Drowned — terminal link established"
	}
	if _, err := io.WriteString(safeOut, banner+"\n"+sess.Prompt()); err != nil {
		return err
	}

	// Close an internal pipe on session end or ctx cancellation so blocking reads unblock promptly.
	pr, pw := io.Pipe()
	go func() {
		_, copyErr := io.Copy(pw, in)
		_ = pw.CloseWithError(copyErr)
	}()
	go func() {
		<-runCtx.Done()
		_ = pr.CloseWithError(ctx.Err())
	}()
	inReader := pr

	var echoOut io.Writer
	if echo {
		echoOut = safeOut
	}
	reader := newTerminalLineReader(inReader, echoOut)
	reader.historyFn = sess.History
	reader.promptFn = sess.Prompt

	for {
		line, rerr := reader.ReadLine()
		if errors.Is(rerr, errInterruptLine) {
			if _, werr := io.WriteString(safeOut, sess.Prompt()); werr != nil {
				return werr
			}
			continue
		}
		if rerr != nil && len(line) == 0 {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return rerr
		}

		trimmed := strings.TrimSpace(line)
		if trimmed != "" {
			exited, execErr := sess.Exec(ctx, line, safeOut, safeOut)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			_ = execErr
			if exited {
				return nil
			}
		}

		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return nil
			}
			return rerr
		}

		if _, werr := io.WriteString(safeOut, sess.Prompt()); werr != nil {
			return werr
		}
	}
}

const (
	rewrittenPrefix = "__coreutils_"
	rewrittenType   = "__coreutils_type"
)

var interceptedBuiltins = map[string]bool{
	"ls": true, "stat": true, "find": true, "chmod": true, "chown": true,
	"cat": true, "head": true, "tail": true, "grep": true, "sort": true,
	"uniq": true, "cut": true, "wc": true, "strings": true, "xxd": true,
	"base64": true, "ps": true, "kill": true, "env": true, "id": true,
	"whoami": true, "date": true, "history": true,
}

func (s *Session) callHandler(_ context.Context, args []string) ([]string, error) {
	if len(args) == 0 {
		return args, nil
	}
	if interceptedBuiltins[args[0]] {
		cp := make([]string, len(args))
		copy(cp, args)
		cp[0] = rewrittenPrefix + args[0]
		return cp, nil
	}
	switch args[0] {
	case "type", "hash":
		cp := make([]string, len(args))
		copy(cp, args)
		cp[0] = rewrittenType
		return cp, nil
	case "command":
		for _, a := range args[1:] {
			if a == "--" {
				break
			}
			if strings.HasPrefix(a, "-") && (strings.ContainsRune(a, 'v') || strings.ContainsRune(a, 'V')) {
				out := []string{rewrittenType}
				for _, rem := range args[1:] {
					if !strings.HasPrefix(rem, "-") {
						out = append(out, rem)
					}
				}
				return out, nil
			}
		}
	}
	return args, nil
}

func (s *Session) execMiddleware(_ interp.ExecHandlerFunc) interp.ExecHandlerFunc {
	return func(c context.Context, args []string) error {
		if len(args) == 0 {
			return nil
		}
		hc := interp.HandlerCtx(c)
		cmdName := args[0]
		cmdArgs := args[1:]

		if cmdName == rewrittenType {
			return s.runSafeType(c, hc, cmdArgs)
		}
		if strings.HasPrefix(cmdName, rewrittenPrefix) {
			cmdName = strings.TrimPrefix(cmdName, rewrittenPrefix)
		}

		// Strip leading /bin/ or /usr/bin/ path so `/bin/ls` resolves to curated builtin `ls`
		// without ever consulting the host OS filesystem.
		if strings.HasPrefix(cmdName, "/bin/") {
			cmdName = strings.TrimPrefix(cmdName, "/bin/")
		} else if strings.HasPrefix(cmdName, "/usr/bin/") {
			cmdName = strings.TrimPrefix(cmdName, "/usr/bin/")
		}

		if cmdName == "clear" {
			_, _ = io.WriteString(hc.Stdout, "\x1b[2J\x1b[H")
			return nil
		}

		envMap := extractEnviron(hc.Env)
		historySnapshot := make([]string, len(s.history))
		copy(historySnapshot, s.history)

		ec := &coreutils.ExecContext{
			FS:       s.fsys,
			Procs:    s.procs,
			Sockets:  s.sockets,
			Stdin:    hc.Stdin,
			Stdout:   hc.Stdout,
			Stderr:   hc.Stderr,
			Cwd:      cleanVirtual(hc.Dir),
			SetCwd:   func(dir string) { s.runner.Dir = cleanVirtual(dir) },
			Env:      envMap,
			UID:      s.meta.DefaultUID,
			GID:      s.meta.DefaultGID,
			User:     s.meta.DefaultUser,
			Hostname: s.meta.Hostname,
			History:  historySnapshot,
			Now:      s.now,
		}

		if code, ok := coreutils.DispatchBuiltin(c, ec, cmdName, cmdArgs); ok {
			if code != 0 {
				return interp.NewExitStatus(uint8(code))
			}
			return nil
		}

		// NEVER call `next(c, args)`: DefaultExecHandler invokes host os/exec!
		_, _ = fmt.Fprintf(hc.Stderr, "sh: %s: command not found\n", args[0])
		return interp.NewExitStatus(127)
	}
}

func (s *Session) runSafeType(ctx context.Context, hc interp.HandlerContext, names []string) error {
	if len(names) == 0 {
		return nil
	}
	code := 0
	probe := &coreutils.ExecContext{FS: s.fsys, Procs: s.procs, Sockets: s.sockets, Stdout: io.Discard, Stderr: io.Discard}
	for _, name := range names {
		if isShellKeywordOrBuiltin(name) {
			_, _ = fmt.Fprintf(hc.Stdout, "%s is a shell builtin\n", name)
			continue
		}
		if _, ok := coreutils.DispatchBuiltin(ctx, probe, name, []string{"--"}); ok || name == "kill" || name == "clear" {
			_, _ = fmt.Fprintf(hc.Stdout, "/bin/%s\n", name)
			continue
		}
		_, _ = fmt.Fprintf(hc.Stderr, "sh: type: %s: not found\n", name)
		code = 1
	}
	if code != 0 {
		return interp.NewExitStatus(uint8(code))
	}
	return nil
}

func isShellKeywordOrBuiltin(name string) bool {
	switch name {
	case "cd", "pwd", "echo", "printf", "exit", "export", "unset", "set", "true", "false", ":", "test", "[", "read", "umask", "eval", "source", ".":
		return true
	default:
		return false
	}
}

func (s *Session) openHandler(c context.Context, p string, flags int, mode fs.FileMode) (io.ReadWriteCloser, error) {
	hc := interp.HandlerCtx(c)
	resolved := resolveVirtual(hc.Dir, p)
	// Special virtual /dev pseudo-devices commonly used in shell pipelines.
	switch resolved {
	case "/dev/null":
		return devNullFile{}, nil
	}
	rwc, err := s.fsys.Open(c, resolved, flags, mode)
	if err != nil {
		return nil, &fs.PathError{Op: "open", Path: p, Err: err}
	}
	return rwc, nil
}

func (s *Session) statHandler(c context.Context, name string, followSymlinks bool) (fs.FileInfo, error) {
	hc := interp.HandlerCtx(c)
	resolved := resolveVirtual(hc.Dir, name)
	if resolved == "/dev/null" {
		return vfsFileInfo{inode: &vfs.Inode{Name: "null", Type: vfs.NodeFile, Mode: 0666}}, nil
	}
	var (
		inode *vfs.Inode
		err   error
	)
	if followSymlinks {
		inode, err = s.fsys.Stat(c, resolved)
	} else {
		inode, err = s.fsys.Lstat(c, resolved)
	}
	if err != nil {
		return nil, &fs.PathError{Op: "stat", Path: name, Err: err}
	}
	return vfsFileInfo{inode: inode}, nil
}

func (s *Session) readDirHandler(c context.Context, p string) ([]fs.DirEntry, error) {
	hc := interp.HandlerCtx(c)
	resolved := resolveVirtual(hc.Dir, p)
	nodes, err := s.fsys.ReadDir(c, resolved)
	if err != nil {
		return nil, &fs.PathError{Op: "readdir", Path: p, Err: err}
	}
	entries := make([]fs.DirEntry, 0, len(nodes))
	for _, n := range nodes {
		entries = append(entries, vfsDirEntry{inode: n})
	}
	return entries, nil
}

func (s *Session) accessHandler(c context.Context, p string, mode interp.AccessMode) error {
	hc := interp.HandlerCtx(c)
	resolved := resolveVirtual(hc.Dir, p)
	inode, err := s.fsys.Stat(c, resolved)
	if err != nil {
		return &fs.PathError{Op: "access", Path: p, Err: err}
	}
	if s.meta.DefaultUID == 0 {
		return nil
	}
	var want fs.FileMode
	if mode&interp.AccessRead != 0 {
		want |= 04
	}
	if mode&interp.AccessWrite != 0 {
		want |= 02
	}
	if mode&interp.AccessExec != 0 {
		want |= 01
	}
	perm := inode.Mode.Perm()
	var allowed bool
	if s.meta.DefaultUID == inode.UID {
		allowed = ((perm >> 6) & want) == want
	} else {
		grpOK := ((perm >> 3) & want) == want
		othOK := (perm & want) == want
		switch {
		case s.meta.DefaultGID == inode.GID:
			allowed = grpOK
		case grpOK == othOK:
			allowed = othOK
		case s.actorInGroup(c, inode.GID):
			allowed = grpOK
		default:
			allowed = othOK
		}
	}
	if !allowed {
		return &fs.PathError{Op: "access", Path: p, Err: vfs.ErrPermission}
	}
	return nil
}

func (s *Session) actorInGroup(c context.Context, gid uint32) bool {
	readFile := func(vpath string) string {
		rc, err := s.fsys.Open(c, vpath, 0, 0)
		if err != nil {
			return ""
		}
		defer rc.Close()
		b, err := io.ReadAll(rc)
		if err != nil {
			return ""
		}
		return string(b)
	}
	var uname string
	if pw := readFile("/etc/passwd"); pw != "" {
		for _, line := range strings.Split(pw, "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 4 || parts[0] == "" {
				continue
			}
			uid64, err := strconv.ParseUint(parts[2], 10, 32)
			if err == nil && uint32(uid64) == s.meta.DefaultUID {
				uname = parts[0]
				break
			}
		}
	}
	if uname == "" {
		uname = s.meta.DefaultUser
	}
	if uname == "" {
		return false
	}
	if gr := readFile("/etc/group"); gr != "" {
		for _, line := range strings.Split(gr, "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 4 {
				continue
			}
			gid64, err := strconv.ParseUint(parts[2], 10, 32)
			if err != nil || uint32(gid64) != gid {
				continue
			}
			for _, member := range strings.Split(strings.TrimSpace(parts[3]), ",") {
				if strings.TrimSpace(member) == uname {
					return true
				}
			}
		}
	}
	return false
}

func (s *Session) procSubstHandler(_ context.Context, _ syntax.ProcOperator) (*interp.ProcSubstFile, error) {
	return nil, errors.New("process substitution disabled in sandbox")
}

func extractEnviron(env expand.Environ) map[string]string {
	out := make(map[string]string)
	if env == nil {
		return out
	}
	env.Each(func(name string, vr expand.Variable) bool {
		if vr.IsSet() && vr.Exported {
			out[name] = vr.String()
		}
		return true
	})
	return out
}

func cleanVirtual(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if cleaned == "." || cleaned == "/.." || strings.HasPrefix(cleaned, "/../") {
		return "/"
	}
	return cleaned
}

func resolveVirtual(cwd, target string) string {
	if target == "" {
		return cleanVirtual(cwd)
	}
	if strings.HasPrefix(target, "/") {
		return cleanVirtual(target)
	}
	return cleanVirtual(path.Join(cleanVirtual(cwd), target))
}

type vfsFileInfo struct {
	inode *vfs.Inode
}

func (fi vfsFileInfo) Name() string { return fi.inode.Name }
func (fi vfsFileInfo) Size() int64  { return int64(len(fi.inode.Content)) }
func (fi vfsFileInfo) Mode() fs.FileMode {
	m := fi.inode.Mode
	switch fi.inode.Type {
	case vfs.NodeDir:
		m |= fs.ModeDir
	case vfs.NodeSymlink:
		m |= fs.ModeSymlink
	}
	return m
}
func (fi vfsFileInfo) ModTime() time.Time { return fi.inode.ModTime }
func (fi vfsFileInfo) IsDir() bool        { return fi.inode.Type == vfs.NodeDir }
func (fi vfsFileInfo) Sys() any           { return fi.inode }

type vfsDirEntry struct {
	inode *vfs.Inode
}

func (de vfsDirEntry) Name() string               { return de.inode.Name }
func (de vfsDirEntry) IsDir() bool                { return de.inode.Type == vfs.NodeDir }
func (de vfsDirEntry) Type() fs.FileMode          { return vfsFileInfo{inode: de.inode}.Mode().Type() }
func (de vfsDirEntry) Info() (fs.FileInfo, error) { return vfsFileInfo{inode: de.inode}, nil }

type devNullFile struct{}

func (devNullFile) Read([]byte) (int, error)    { return 0, io.EOF }
func (devNullFile) Write(p []byte) (int, error) { return len(p), nil }
func (devNullFile) Close() error                { return nil }

type dynamicWriter struct {
	get func() io.Writer
}

func (d *dynamicWriter) Write(p []byte) (int, error) {
	w := d.get()
	if w == nil {
		return len(p), nil
	}
	return w.Write(p)
}

type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (s *syncWriter) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.w.Write(p)
}

type cappedWriter struct {
	mu        sync.Mutex
	w         io.Writer
	n         int
	limit     int
	truncated bool
}

func newCappedWriter(w io.Writer, limit int) *cappedWriter {
	if w == nil {
		w = io.Discard
	}
	if limit <= 0 {
		limit = streamLimit
	}
	return &cappedWriter{w: w, limit: limit}
}

func (w *cappedWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.truncated {
		return len(p), nil
	}
	remaining := w.limit - w.n
	if len(p) <= remaining {
		n, err := w.w.Write(p)
		w.n += n
		if err != nil {
			return n, err
		}
		return len(p), nil
	}
	if remaining > 0 {
		n, err := w.w.Write(p[:remaining])
		w.n += n
		if err != nil {
			return n, err
		}
	}
	w.truncated = true
	if _, err := io.WriteString(w.w, truncationMarker); err != nil {
		return remaining, err
	}
	return len(p), nil
}

var errInterruptLine = errors.New("interrupt line")

// terminalLineReader buffers input with bufio.Reader while supporting LF, CR
// (sent by xterm.js on Enter), CRLF without double-firing, UTF-8 rune-safe
// cursor movement (Left/Right/Home/End/Ctrl-A/Ctrl-E), mid-line insertion,
// Backspace, Delete, Ctrl-C, Ctrl-D, Ctrl-L screen clear, Up/Down history
// navigation with draft preservation, and optional terminal echo.
type terminalLineReader struct {
	br        *bufio.Reader
	echo      io.Writer
	historyFn func() []string
	promptFn  func() string
	buf       []rune
	cursor    int
	lastWasCR bool
}

func newLineReader(r io.Reader) *terminalLineReader {
	return newTerminalLineReader(r, nil)
}

func newTerminalLineReader(r io.Reader, echo io.Writer) *terminalLineReader {
	return &terminalLineReader{
		br:   bufio.NewReaderSize(r, 4096),
		echo: echo,
	}
}

func (r *terminalLineReader) ReadLine() (string, error) {
	var histSnap []string
	if r.historyFn != nil {
		histSnap = r.historyFn()
	}
	histIdx := len(histSnap)
	var draft []rune

	for {
		rn, _, err := r.br.ReadRune()
		if err != nil {
			s := string(r.buf)
			r.buf = r.buf[:0]
			r.cursor = 0
			return s, err
		}

		if rn == '\n' {
			if r.lastWasCR && len(r.buf) == 0 {
				r.lastWasCR = false
				continue
			}
			r.lastWasCR = false
			if r.echo != nil {
				_, _ = io.WriteString(r.echo, "\n")
			}
			line := string(r.buf)
			r.buf = r.buf[:0]
			r.cursor = 0
			return line, nil
		}

		r.lastWasCR = false

		switch rn {
		case '\r':
			r.lastWasCR = true
			if r.echo != nil {
				_, _ = io.WriteString(r.echo, "\n")
			}
			line := string(r.buf)
			r.buf = r.buf[:0]
			r.cursor = 0
			return line, nil

		case 0x01: // Ctrl-A (Home)
			r.moveHome()

		case 0x03: // Ctrl-C
			r.buf = r.buf[:0]
			r.cursor = 0
			if r.echo != nil {
				_, _ = io.WriteString(r.echo, "^C\n")
			}
			return "", errInterruptLine

		case 0x04: // Ctrl-D
			if len(r.buf) == 0 {
				if r.echo != nil {
					_, _ = io.WriteString(r.echo, "\n")
				}
				return "", io.EOF
			}

		case 0x05: // Ctrl-E (End)
			r.moveEnd()

		case 0x0c: // Ctrl-L (clear screen + redraw prompt and current line)
			r.clearAndRedraw()

		case 0x7f, 0x08: // Backspace / DEL
			r.backspace()

		case 0x1b: // ANSI escape sequence (arrows, Home, End, Delete, etc.)
			r.handleEscapeSequence(histSnap, &histIdx, &draft)

		default:
			if rn >= 0x20 || rn == '\t' {
				r.insertRune(rn)
			}
		}
	}
}

func (r *terminalLineReader) insertRune(rn rune) {
	if r.cursor == len(r.buf) {
		r.buf = append(r.buf, rn)
		r.cursor++
		if r.echo != nil {
			_, _ = io.WriteString(r.echo, string(rn))
		}
		return
	}
	r.buf = append(r.buf, 0)
	copy(r.buf[r.cursor+1:], r.buf[r.cursor:])
	r.buf[r.cursor] = rn
	r.cursor++
	if r.echo != nil {
		tailLen := len(r.buf) - r.cursor
		var sb strings.Builder
		sb.WriteString(string(r.buf[r.cursor-1:]))
		if tailLen > 0 {
			fmt.Fprintf(&sb, "\x1b[%dD", tailLen)
		}
		_, _ = io.WriteString(r.echo, sb.String())
	}
}

func (r *terminalLineReader) backspace() {
	if r.cursor == 0 {
		return
	}
	if r.cursor == len(r.buf) {
		r.buf = r.buf[:len(r.buf)-1]
		r.cursor--
		if r.echo != nil {
			_, _ = io.WriteString(r.echo, "\b \b")
		}
		return
	}
	copy(r.buf[r.cursor-1:], r.buf[r.cursor:])
	r.buf = r.buf[:len(r.buf)-1]
	r.cursor--
	if r.echo != nil {
		tail := r.buf[r.cursor:]
		var sb strings.Builder
		sb.WriteByte('\b')
		sb.WriteString(string(tail))
		sb.WriteString("\x1b[K")
		if len(tail) > 0 {
			fmt.Fprintf(&sb, "\x1b[%dD", len(tail))
		}
		_, _ = io.WriteString(r.echo, sb.String())
	}
}

func (r *terminalLineReader) deleteAtCursor() {
	if r.cursor >= len(r.buf) {
		return
	}
	copy(r.buf[r.cursor:], r.buf[r.cursor+1:])
	r.buf = r.buf[:len(r.buf)-1]
	if r.echo != nil {
		tail := r.buf[r.cursor:]
		var sb strings.Builder
		sb.WriteString(string(tail))
		sb.WriteString("\x1b[K")
		if len(tail) > 0 {
			fmt.Fprintf(&sb, "\x1b[%dD", len(tail))
		}
		_, _ = io.WriteString(r.echo, sb.String())
	}
}

func (r *terminalLineReader) moveLeft() {
	if r.cursor == 0 {
		return
	}
	r.cursor--
	if r.echo != nil {
		_, _ = io.WriteString(r.echo, "\x1b[D")
	}
}

func (r *terminalLineReader) moveRight() {
	if r.cursor >= len(r.buf) {
		return
	}
	r.cursor++
	if r.echo != nil {
		_, _ = io.WriteString(r.echo, "\x1b[C")
	}
}

func (r *terminalLineReader) moveHome() {
	if r.cursor == 0 {
		return
	}
	n := r.cursor
	r.cursor = 0
	if r.echo != nil {
		_, _ = fmt.Fprintf(r.echo, "\x1b[%dD", n)
	}
}

func (r *terminalLineReader) moveEnd() {
	if r.cursor >= len(r.buf) {
		return
	}
	n := len(r.buf) - r.cursor
	r.cursor = len(r.buf)
	if r.echo != nil {
		_, _ = fmt.Fprintf(r.echo, "\x1b[%dC", n)
	}
}

func (r *terminalLineReader) clearAndRedraw() {
	if r.echo == nil {
		return
	}
	var sb strings.Builder
	sb.WriteString("\x1b[2J\x1b[H")
	if r.promptFn != nil {
		sb.WriteString(r.promptFn())
	}
	sb.WriteString(string(r.buf))
	if rem := len(r.buf) - r.cursor; rem > 0 {
		fmt.Fprintf(&sb, "\x1b[%dD", rem)
	}
	_, _ = io.WriteString(r.echo, sb.String())
}

func (r *terminalLineReader) replaceLine(next []rune) {
	oldCursor := r.cursor
	r.buf = append(r.buf[:0], next...)
	r.cursor = len(r.buf)
	if r.echo == nil {
		return
	}
	var sb strings.Builder
	if oldCursor > 0 {
		fmt.Fprintf(&sb, "\x1b[%dD", oldCursor)
	}
	sb.WriteString("\x1b[K")
	sb.WriteString(string(r.buf))
	_, _ = io.WriteString(r.echo, sb.String())
}

func (r *terminalLineReader) historyUp(histSnap []string, histIdx *int, draft *[]rune) {
	if len(histSnap) == 0 || *histIdx <= 0 {
		return
	}
	if *histIdx == len(histSnap) {
		*draft = append((*draft)[:0], r.buf...)
	}
	*histIdx--
	r.replaceLine([]rune(histSnap[*histIdx]))
}

func (r *terminalLineReader) historyDown(histSnap []string, histIdx *int, draft *[]rune) {
	if *histIdx >= len(histSnap) {
		return
	}
	*histIdx++
	if *histIdx == len(histSnap) {
		r.replaceLine(*draft)
		return
	}
	r.replaceLine([]rune(histSnap[*histIdx]))
}

func (r *terminalLineReader) handleEscapeSequence(histSnap []string, histIdx *int, draft *[]rune) {
	b, err := r.br.ReadByte()
	if err != nil {
		return
	}
	switch b {
	case '[': // CSI sequence: ESC [ <params> <final 0x40..0x7e>
		var params [16]byte
		plen := 0
		for {
			c, err := r.br.ReadByte()
			if err != nil {
				return
			}
			if c >= 0x40 && c <= 0x7e {
				p := string(params[:plen])
				switch {
				case p == "" && c == 'A':
					r.historyUp(histSnap, histIdx, draft)
				case p == "" && c == 'B':
					r.historyDown(histSnap, histIdx, draft)
				case p == "" && c == 'C':
					r.moveRight()
				case p == "" && c == 'D':
					r.moveLeft()
				case p == "" && c == 'H', p == "1" && c == '~':
					r.moveHome()
				case p == "" && c == 'F', p == "4" && c == '~':
					r.moveEnd()
				case p == "3" && c == '~':
					r.deleteAtCursor()
				}
				return
			}
			if c >= 0x20 && c <= 0x3f {
				if plen < len(params) {
					params[plen] = c
					plen++
				}
				continue
			}
			// Unexpected control byte inside CSI: unread it so Ctrl-C/Enter isn't lost.
			_ = r.br.UnreadByte()
			return
		}

	case 'O': // SS3 sequence: ESC O <cmd>
		c, err := r.br.ReadByte()
		if err != nil {
			return
		}
		switch c {
		case 'A':
			r.historyUp(histSnap, histIdx, draft)
		case 'B':
			r.historyDown(histSnap, histIdx, draft)
		case 'C':
			r.moveRight()
		case 'D':
			r.moveLeft()
		case 'H':
			r.moveHome()
		case 'F':
			r.moveEnd()
		}

	default:
		// Standalone ESC followed by another key: unread so the next key isn't lost.
		_ = r.br.UnreadByte()
	}
}
