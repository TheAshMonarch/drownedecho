package shell

import (
	"bytes"
	"context"
	"errors"
	"go/parser"
	"go/token"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/server"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func loadAct1Base(t *testing.T) *vfs.BaseWorld {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "worlds", "act1.yaml"))
	if err != nil {
		t.Fatalf("read act1.yaml: %v", err)
	}
	base, err := vfs.LoadWorldYAML(data)
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	return base
}

func newAct1Session(t *testing.T) *Session {
	t.Helper()
	base := loadAct1Base(t)
	meta := base.Meta()
	sfs := vfs.NewSession(base, vfs.WithActor(meta.DefaultUID, meta.DefaultGID))
	sess, err := NewSession(SessionConfig{
		FS:   sfs,
		Meta: meta,
		Now:  func() time.Time { return time.Date(2099, 11, 14, 3, 45, 0, 0, time.UTC) },
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	return sess
}

func TestNoForbiddenHostImports(t *testing.T) {
	fset := token.NewFileSet()
	astFile, err := parser.ParseFile(fset, "runner.go", nil, parser.ImportsOnly)
	if err != nil {
		t.Fatalf("parse runner.go: %v", err)
	}
	forbidden := map[string]bool{
		"os":            true,
		"os/exec":       true,
		"path/filepath": true,
	}
	for _, imp := range astFile.Imports {
		pkg := strings.Trim(imp.Path.Value, `"`)
		if forbidden[pkg] {
			t.Fatalf("forbidden host package imported in internal/shell/runner.go: %q", pkg)
		}
	}
}

func TestCappedWriterSingleMarkerAndConcurrency(t *testing.T) {
	var dst bytes.Buffer
	w := newCappedWriter(&dst, streamLimit)

	var wg sync.WaitGroup
	chunk := strings.Repeat("A", 32*1024)
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n, err := io.WriteString(w, chunk)
			if err != nil || n != len(chunk) {
				t.Errorf("Write() = %d, %v", n, err)
			}
		}()
	}
	wg.Wait()

	got := dst.String()
	if count := strings.Count(got, "[output truncated]"); count != 1 {
		t.Fatalf("truncation marker count = %d, want 1", count)
	}
	if len(got) != streamLimit+len(truncationMarker) {
		t.Fatalf("total bytes = %d, want %d", len(got), streamLimit+len(truncationMarker))
	}
}

func TestTerminalLineReaderModes(t *testing.T) {
	t.Run("CRLF and LF without double newline", func(t *testing.T) {
		r := newLineReader(strings.NewReader("pwd\r\ncat /x\nwhoami\r"))
		for _, want := range []string{"pwd", "cat /x", "whoami"} {
			got, err := r.ReadLine()
			if err != nil || got != want {
				t.Fatalf("ReadLine() = %q, %v; want %q", got, err, want)
			}
		}
	})

	t.Run("xterm interactive backspace, echo, Ctrl-C, and Ctrl-D", func(t *testing.T) {
		var echo bytes.Buffer
		// Type "lss<BS>\r", then "bad\x03", then "\x04" (Ctrl-D EOF).
		r := newTerminalLineReader(strings.NewReader("lss\x7f\rbad\x03ls -a\r\x04"), &echo)

		line1, err := r.ReadLine()
		if err != nil || line1 != "ls" {
			t.Fatalf("first line = %q, %v; want 'ls'", line1, err)
		}

		_, err = r.ReadLine()
		if !errors.Is(err, errInterruptLine) {
			t.Fatalf("Ctrl-C error = %v; want errInterruptLine", err)
		}

		line2, err := r.ReadLine()
		if err != nil || line2 != "ls -a" {
			t.Fatalf("after Ctrl-C line = %q, %v; want 'ls -a'", line2, err)
		}

		line3, err := r.ReadLine()
		if !errors.Is(err, io.EOF) || line3 != "" {
			t.Fatalf("Ctrl-D = %q, %v; want empty + io.EOF", line3, err)
		}

		if !strings.Contains(echo.String(), "\b \b") || !strings.Contains(echo.String(), "^C\n") {
			t.Fatalf("unexpected echo stream: %q", echo.String())
		}
	})
}

func TestSessionSandboxIsolationAndHostEscapePrevention(t *testing.T) {
	sess := newAct1Session(t)
	ctx := context.Background()

	cases := []struct {
		name       string
		cmd        string
		wantStdout string
		wantStderr string
		wantErr    bool
	}{
		{
			name:       "unknown external binary blocked (no os/exec)",
			cmd:        "python3 --version",
			wantStderr: "sh: python3: command not found",
			wantErr:    true,
		},
		{
			name:       "absolute host binary blocked",
			cmd:        "/usr/bin/uname -a",
			wantStderr: "sh: /usr/bin/uname: command not found",
			wantErr:    true,
		},
		{
			name:       "type builtin does not probe host PATH",
			cmd:        "type sh python3 ls cd",
			wantStdout: "sh: type: sh: not found", // wait: check stdout vs stderr below
			wantStderr: "not found",
			wantErr:    true,
		},
		{
			name:       "command -v does not leak host binaries",
			cmd:        "command -v curl",
			wantStderr: "sh: type: curl: not found",
			wantErr:    true,
		},
		{
			name:       "command -v resolves virtual builtin",
			cmd:        "command -v grep",
			wantStdout: "/bin/grep",
		},
		{
			name:       "process substitution disabled in sandbox",
			cmd:        "cat <(echo secret)",
			wantStderr: "process substitution disabled",
			wantErr:    true,
		},
		{
			name:       "traversal above root stays inside virtual root",
			cmd:        "cat /../../../../../../etc/hostname",
			wantStdout: "abyssal-relay-01",
		},
		{
			name:       "globbing reads VFS only via ReadDirHandler2",
			cmd:        "ls /var/log/*.log",
			wantStdout: "/var/log/auth.log",
		},
		{
			name:       "shell test builtin uses VFS StatHandler and AccessHandler",
			cmd:        "[ -f /etc/passwd ] && [ ! -r /opt/telemetry/vault/relay_key.enc ] && echo sandbox-ok",
			wantStdout: "sandbox-ok",
		},
		{
			name:       "syntax error reported cleanly on stderr",
			cmd:        "echo 'unterminated",
			wantStderr: "sh: syntax error:",
			wantErr:    true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			_, err := sess.Exec(ctx, tc.cmd, &stdout, &stderr)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %q, got nil (stdout=%q stderr=%q)", tc.cmd, stdout.String(), stderr.String())
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error for %q: %v (stderr=%q)", tc.cmd, err, stderr.String())
			}
			if tc.name == "type builtin does not probe host PATH" {
				if !strings.Contains(stdout.String(), "/bin/ls") || !strings.Contains(stdout.String(), "cd is a shell builtin") {
					t.Fatalf("type stdout = %q", stdout.String())
				}
				if !strings.Contains(stderr.String(), "python3: not found") {
					t.Fatalf("type stderr = %q", stderr.String())
				}
				return
			}
			if tc.wantStdout != "" && !strings.Contains(stdout.String(), tc.wantStdout) {
				t.Fatalf("stdout = %q, want substring %q", stdout.String(), tc.wantStdout)
			}
			if tc.wantStderr != "" && !strings.Contains(stderr.String(), tc.wantStderr) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.wantStderr)
			}
		})
	}
}

func TestDistinctStdoutAndStderrStreams(t *testing.T) {
	sess := newAct1Session(t)
	var stdout, stderr bytes.Buffer
	_, err := sess.Exec(context.Background(), "cat /etc/hostname /missing_file", &stdout, &stderr)
	if err == nil {
		t.Fatal("expected non-zero exit error")
	}
	if strings.TrimSpace(stdout.String()) != "abyssal-relay-01" {
		t.Fatalf("stdout = %q, want 'abyssal-relay-01'", stdout.String())
	}
	if !strings.Contains(stderr.String(), "No such file or directory") {
		t.Fatalf("stderr = %q, want 'No such file or directory'", stderr.String())
	}
	if strings.Contains(stdout.String(), "No such file") {
		t.Fatalf("stderr leaked into stdout: %q", stdout.String())
	}
}

func TestSessionStatePersistenceRedirectsAndPipelines(t *testing.T) {
	sess := newAct1Session(t)
	ctx := context.Background()

	mustExec := func(line string) string {
		t.Helper()
		var out, errBuf bytes.Buffer
		exited, err := sess.Exec(ctx, line, &out, &errBuf)
		if err != nil || exited {
			t.Fatalf("Exec(%q) exited=%v err=%v stderr=%q", line, exited, err, errBuf.String())
		}
		return strings.TrimSpace(out.String())
	}

	if got := mustExec("pwd"); got != "/home/investigator" {
		t.Fatalf("initial pwd = %q, want /home/investigator", got)
	}
	if got := mustExec("whoami"); got != "investigator" {
		t.Fatalf("whoami = %q, want investigator", got)
	}
	if got := mustExec("id"); !strings.Contains(got, "uid=1000(investigator)") || !strings.Contains(got, "1001(sonar_svc)") {
		t.Fatalf("id = %q", got)
	}

	// Working directory persistence + cd - + cd (HOME).
	mustExec("cd /tmp")
	if got := mustExec("pwd"); got != "/tmp" {
		t.Fatalf("after cd /tmp, pwd = %q", got)
	}
	// Relative redirect writes into /tmp/notes.txt, not /notes.txt!
	mustExec("echo alpha > notes.txt")
	mustExec("echo beta >> notes.txt")
	if got := mustExec("cat /tmp/notes.txt | wc -l"); got != "2" {
		t.Fatalf("notes.txt line count = %q, want 2", got)
	}
	mustExec("cd - >/dev/null")
	if got := mustExec("pwd"); got != "/home/investigator" {
		t.Fatalf("after cd -, pwd = %q", got)
	}

	// Environment variable persistence across commands.
	mustExec("export SECTOR=trench-04")
	if got := mustExec("env | grep ^SECTOR="); got != "SECTOR=trench-04" {
		t.Fatalf("exported env = %q, want SECTOR=trench-04", got)
	}
	mustExec("unset SECTOR")
	var out, errBuf bytes.Buffer
	_, err := sess.Exec(ctx, "env | grep ^SECTOR=", &out, &errBuf)
	if err == nil || out.Len() != 0 {
		t.Fatalf("expected SECTOR to be unset, got out=%q err=%v", out.String(), err)
	}

	// History persistence.
	hist := mustExec("history")
	if !strings.Contains(hist, "export SECTOR=trench-04") || !strings.Contains(hist, "echo alpha > notes.txt") {
		t.Fatalf("history missing prior commands: %q", hist)
	}

	// Exit builtin signals session termination.
	exited, _ := sess.Exec(ctx, "exit", &out, &errBuf)
	if !exited {
		t.Fatal("expected exited=true on exit builtin")
	}
}

func TestPipelineTimeoutAndBackgroundContainment(t *testing.T) {
	base := loadAct1Base(t)
	meta := base.Meta()
	sess, err := NewSession(SessionConfig{
		FS:             vfs.NewSession(base, vfs.WithActor(meta.DefaultUID, meta.DefaultGID)),
		Meta:           meta,
		CommandTimeout: 120 * time.Millisecond,
	})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}

	start := time.Now()
	var stdout, stderr bytes.Buffer
	_, err = sess.Exec(context.Background(), "while true; do echo spin; done | grep spin", &stdout, &stderr)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded, got %v", err)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("pipeline timeout took too long: %v", elapsed)
	}
	if !strings.Contains(stderr.String(), "timed out") {
		t.Fatalf("missing timeout diagnostic on stderr: %q", stderr.String())
	}

	// Background job cannot outlive command budget or keep writing after Exec returns.
	stdout.Reset()
	stderr.Reset()
	_, _ = sess.Exec(context.Background(), "(while true; do echo bg; done) &", &stdout, &stderr)
	snapLen := stdout.Len()
	time.Sleep(50 * time.Millisecond)
	if stdout.Len() != snapLen {
		t.Fatalf("background job continued writing after Exec returned (%d -> %d)", snapLen, stdout.Len())
	}

	// Session remains usable for subsequent commands after timeout!
	stdout.Reset()
	stderr.Reset()
	if _, err := sess.Exec(context.Background(), "echo recovered", &stdout, &stderr); err != nil {
		t.Fatalf("post-timeout Exec failed: %v", err)
	}
	if strings.TrimSpace(stdout.String()) != "recovered" {
		t.Fatalf("post-timeout stdout = %q", stdout.String())
	}
}

func TestOutputStreamCapAcrossShellLoop(t *testing.T) {
	sess := newAct1Session(t)
	var stdout, stderr bytes.Buffer
	// Generate >256 KiB rapidly using doubled shell variable strings (16 doublings of 32 bytes = 2 MiB).
	script := `s="0123456789abcdef0123456789abcdef"; for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14; do s="$s$s"; done; echo "$s"`
	_, err := sess.Exec(context.Background(), script, &stdout, &stderr)
	if err != nil {
		t.Fatalf("Exec error: %v (stderr=%q)", err, stderr.String())
	}
	if strings.Count(stdout.String(), "[output truncated]") != 1 {
		t.Fatalf("expected exactly 1 truncation marker, got %d", strings.Count(stdout.String(), "[output truncated]"))
	}
	if stdout.Len() != streamLimit+len(truncationMarker) {
		t.Fatalf("stdout len = %d, want %d", stdout.Len(), streamLimit+len(truncationMarker))
	}
}

func TestAct1EndToEndSolveAndConcurrentSessionIsolation(t *testing.T) {
	base := loadAct1Base(t)
	runner := NewWorldSessionRunner(base)
	runner.Echo = false

	// Run two concurrent sessions: Session 1 solves Act 1 completely; Session 2 verifies
	// its own VFS and process table remain untouched.
	var wg sync.WaitGroup
	var out1, out2 bytes.Buffer

	solveScript := strings.Join([]string{
		"cat ~/README.txt",
		"ps aux",
		"cat /proc/412/cmdline",
		"cat /proc/uptime",
		"base64 -d /opt/telemetry/packet.b64",
		"strings /var/spool/telemetry/exfil_chunk.bin",
		"xxd -l 16 /var/spool/telemetry/exfil_chunk.bin",
		"kill 1",
		"kill 412",
		"cat /var/log/relay_alert.log",
		"cat /proc/412/cmdline",
		"cat /opt/telemetry/vault/relay_key.enc",
		"chmod 0400 /opt/telemetry/vault/relay_key.enc",
		"cat /etc/relay/vault/relay_key.enc",
		"exit",
	}, "\n") + "\n"

	observerScript := strings.Join([]string{
		"ps aux | grep 412",
		"cat /opt/telemetry/vault/relay_key.enc",
		"exit",
	}, "\n") + "\n"

	wg.Add(2)
	go func() {
		defer wg.Done()
		resizeCh := make(chan server.PtySize, 2)
		resizeCh <- server.PtySize{Cols: 120, Rows: 40}
		if err := runner.Run(context.Background(), "solver", strings.NewReader(solveScript), &out1, resizeCh); err != nil {
			t.Errorf("solver Run: %v", err)
		}
	}()
	go func() {
		defer wg.Done()
		if err := runner.Run(context.Background(), "observer", strings.NewReader(observerScript), &out2, nil); err != nil {
			t.Errorf("observer Run: %v", err)
		}
	}()
	wg.Wait()

	got1 := out1.String()
	requiredInSolver := []string{
		"ABYSSAL RELAY NODE 01",
		"INCIDENT BRIEFING",
		"abyssal-exfil",
		"OPERATOR_OVERRIDE: check /var/spool/telemetry/exfil_chunk.bin and sever PID 412",
		"OVERRIDE_TOKEN=ECH0-7749-DROWNED",
		"00000000: 4142 5953",
		"Operation not permitted", // kill 1
		"ALERT: abyssal-exfil (pid 412) terminated",
		"Permission denied", // before chmod 0400
		"RELAY_KEY=ECHO-DROWNED-7749-ABYSSAL",
	}
	for _, want := range requiredInSolver {
		if !strings.Contains(got1, want) {
			t.Fatalf("solver output missing %q\nfull output:\n%s", want, got1)
		}
	}

	got2 := out2.String()
	if !strings.Contains(got2, "abyssal-exfil") {
		t.Fatalf("observer session lost PID 412 (cross-session mutation!): %s", got2)
	}
	if strings.Contains(got2, "RELAY_KEY=ECHO-DROWNED-7749-ABYSSAL") {
		t.Fatalf("observer session read unlocked vault from solver session!: %s", got2)
	}
}

func TestSessionRunnerContextCancellation(t *testing.T) {
	base := loadAct1Base(t)
	runner := NewWorldSessionRunner(base)
	pr, pw := io.Pipe()
	defer pw.Close()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		var out bytes.Buffer
		done <- runner.Run(ctx, "cancel-test", pr, &out, nil)
	}()

	time.Sleep(30 * time.Millisecond)
	cancel()

	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run() error = %v, want context.Canceled", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run() did not exit promptly after context cancellation")
	}
}
