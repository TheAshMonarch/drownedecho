package shell

import (
	"bytes"
	"context"
	"encoding/json"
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

	"github.com/theashmonarch/echoes-of-the-drowned/internal/coreutils"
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

type staticSocketLister struct {
	sockets []coreutils.Socket
}

func (l staticSocketLister) ListSockets(_ context.Context) ([]coreutils.Socket, error) {
	out := make([]coreutils.Socket, len(l.sockets))
	copy(out, l.sockets)
	return out, nil
}

func buildDrillWorld(t *testing.T, yamlText string) *vfs.BaseWorld {
	t.Helper()
	w, err := vfs.LoadWorldYAML([]byte(yamlText))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	return w
}

func TestSocketAdapterWiringAndShellKillFiltering(t *testing.T) {
	world := buildDrillWorld(t, `
world:
  id: shell-sockets
  hostname: relay-sock
  default_user: root
  default_uid: 0
  default_gid: 0
processes:
  - pid: 118
    ppid: 1
    uid: 0
    user: root
    command: "/usr/sbin/sshd -D"
    protected: true
  - pid: 412
    ppid: 1
    uid: 1001
    user: sonar_svc
    command: "/tmp/.cache/abyssal-exfil"
    protected: false
sockets:
  - proto: tcp
    local_addr: "0.0.0.0:22"
    remote_addr: "0.0.0.0:0"
    state: LISTEN
    pid: 118
    program: sshd
  - proto: tcp
    local_addr: "10.44.0.12:51944"
    remote_addr: "198.51.100.44:9001"
    state: ESTAB
    pid: 412
    program: abyssal-exfil
  - proto: udp
    local_addr: "0.0.0.0:68"
    remote_addr: "0.0.0.0:0"
    state: UNCONN
    pid: 0
`)

	meta := world.Meta()
	sfs := vfs.NewSession(world, vfs.WithActor(meta.DefaultUID, meta.DefaultGID))
	sess, err := NewSession(SessionConfig{FS: sfs, Meta: meta})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if sess.sockets == nil {
		t.Fatal("expected Session.sockets adapter to be wired from *vfs.SessionFS")
	}

	ctx := context.Background()
	before, err := sess.sockets.ListSockets(ctx)
	if err != nil {
		t.Fatalf("ListSockets before kill: %v", err)
	}
	if len(before) != 3 {
		t.Fatalf("ListSockets before kill = %+v, want 3 sockets", before)
	}
	if before[1].RemoteAddr != "198.51.100.44:9001" || before[1].PID != 412 || before[1].Program != "abyssal-exfil" {
		t.Fatalf("unexpected converted coreutils.Socket: %+v", before[1])
	}

	var stdout, stderr bytes.Buffer
	if _, err := sess.Exec(ctx, "kill 412", &stdout, &stderr); err != nil {
		t.Fatalf("Exec(kill 412): %v (stderr=%q)", err, stderr.String())
	}

	after, err := sess.sockets.ListSockets(ctx)
	if err != nil {
		t.Fatalf("ListSockets after kill: %v", err)
	}
	if len(after) != 2 {
		t.Fatalf("ListSockets after kill = %+v, want 2 sockets", after)
	}
	for _, sk := range after {
		if sk.PID == 412 {
			t.Fatalf("expected PID 412 socket to be filtered out after kill, got %+v", after)
		}
	}

	// Custom Sockets override in SessionConfig takes precedence when supplied.
	override := staticSocketLister{sockets: []coreutils.Socket{{Proto: "tcp", LocalAddr: "127.0.0.1:9999", State: "LISTEN", PID: 1}}}
	customSess, err := NewSession(SessionConfig{FS: sfs, Meta: meta, Sockets: override})
	if err != nil {
		t.Fatalf("NewSession custom sockets: %v", err)
	}
	gotCustom, err := customSess.sockets.ListSockets(ctx)
	if err != nil || len(gotCustom) != 1 || gotCustom[0].LocalAddr != "127.0.0.1:9999" {
		t.Fatalf("custom Sockets override = %+v, %v", gotCustom, err)
	}
}

func TestScenarioCatalogValidationAndListing(t *testing.T) {
	wAct2 := buildDrillWorld(t, `
world:
  id: b-trench-beacon
  title: "Act 2: Trench Beacon"
  act: 2
  difficulty: hard
  category: Network Forensics
  estimated_minutes: 20
  brief: "Investigate anomalous beacon."
  hints:
    - level: 2
      title: "Second hint"
      body: "Inspect process cmdline"
    - level: 1
      title: "First hint"
      body: "Inspect sockets"
  report_fields:
    - id: beacon_ip
      label: "Beacon IP"
      placeholder: "x.x.x.x"
      kind: text
  evaluation:
    iocs:
      - field_id: beacon_ip
        expected: ["TOP-SECRET-203.0.113.77"]
    required_killed_pids: [777]
    required_removed_paths: ["/tmp/.secret_implant"]
`)
	wAct1Z := buildDrillWorld(t, `
world:
  id: z-ssh-intrusion
  title: "Act 1: SSH Intrusion"
  act: 1
  difficulty: medium
  category: Host Triage
  estimated_minutes: 15
`)
	wAct1A := buildDrillWorld(t, `
world:
  id: a-abyssal-relay
  title: "Act 1: Abyssal Relay"
  act: 1
  difficulty: easy
  category: Incident Containment
  estimated_minutes: 10
`)
	wMissingID, err := vfs.BuildBaseWorld(&vfs.WorldManifest{})
	if err != nil {
		t.Fatalf("BuildBaseWorld empty: %v", err)
	}

	errCases := []struct {
		name   string
		worlds []*vfs.BaseWorld
	}{
		{name: "nil slice", worlds: nil},
		{name: "empty slice", worlds: []*vfs.BaseWorld{}},
		{name: "nil world entry", worlds: []*vfs.BaseWorld{wAct1A, nil}},
		{name: "missing scenario id", worlds: []*vfs.BaseWorld{wMissingID}},
		{name: "duplicate scenario id", worlds: []*vfs.BaseWorld{wAct1A, wAct1A}},
	}
	for _, tc := range errCases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := NewScenarioCatalog(tc.worlds); err == nil {
				t.Fatalf("expected error for %s, got nil", tc.name)
			}
		})
	}

	cat, err := NewScenarioCatalog([]*vfs.BaseWorld{wAct2, wAct1Z, wAct1A})
	if err != nil {
		t.Fatalf("NewScenarioCatalog: %v", err)
	}

	scenarios := cat.ListScenarios()
	if len(scenarios) != 3 {
		t.Fatalf("len(ListScenarios) = %d, want 3", len(scenarios))
	}
	gotOrder := []string{scenarios[0].ID, scenarios[1].ID, scenarios[2].ID}
	wantOrder := []string{"a-abyssal-relay", "z-ssh-intrusion", "b-trench-beacon"}
	if strings.Join(gotOrder, ",") != strings.Join(wantOrder, ",") {
		t.Fatalf("ListScenarios order = %v, want %v (ordered by Act then ID)", gotOrder, wantOrder)
	}

	act2Info := scenarios[2]
	if len(act2Info.Hints) != 2 || act2Info.Hints[0].Level != 1 || act2Info.Hints[1].Level != 2 {
		t.Fatalf("expected sorted hints on b-trench-beacon, got %+v", act2Info.Hints)
	}
	if len(act2Info.ReportFields) != 1 || act2Info.ReportFields[0].ID != "beacon_ip" {
		t.Fatalf("unexpected report fields: %+v", act2Info.ReportFields)
	}

	// Ensure Evaluation answers/secrets are NEVER exposed in ListScenarios JSON.
	rawJSON, err := json.Marshal(scenarios)
	if err != nil {
		t.Fatalf("json.Marshal(scenarios): %v", err)
	}
	for _, forbidden := range []string{"TOP-SECRET-203.0.113.77", ".secret_implant", "777", "evaluation"} {
		if strings.Contains(string(rawJSON), forbidden) {
			t.Fatalf("ListScenarios leaked %q in payload: %s", forbidden, string(rawJSON))
		}
	}

	// Defensive copy check on ListScenarios.
	scenarios[0].Title = "HIJACKED"
	scenarios[2].Hints[0].Body = "HIJACKED"
	fresh := cat.ListScenarios()
	if fresh[0].Title == "HIJACKED" || fresh[2].Hints[0].Body == "HIJACKED" {
		t.Fatal("ListScenarios returned mutable internal state")
	}
}

func TestScenarioCatalogRunAndEvaluateLifecycle(t *testing.T) {
	drillA := buildDrillWorld(t, `
world:
  id: drill-alpha
  title: "Drill Alpha"
  act: 2
  hostname: alpha-node
  default_user: analyst
  default_uid: 1000
  default_gid: 1000
  motd: "WELCOME ALPHA"
  evaluation:
    iocs:
      - field_id: c2_host
        label: "C2 Host"
        expected: ["198.51.100.44:9001"]
      - field_id: token
        label: "Token"
        expected: ["ECH0-ALPHA"]
        match_mode: case_insensitive
    required_killed_pids: [412]
    protected_pids: [247]
processes:
  - pid: 247
    ppid: 1
    uid: 1001
    user: svc
    command: "/opt/sonar-daemon"
    protected: false
  - pid: 412
    ppid: 1
    uid: 1001
    user: svc
    command: "/tmp/exfil"
    protected: false
`)
	drillB := buildDrillWorld(t, `
world:
  id: drill-beta
  title: "Drill Beta"
  act: 1
  hostname: beta-node
  default_user: responder
  default_uid: 1000
  default_gid: 1000
  motd: "WELCOME BETA"
  evaluation:
    iocs:
      - field_id: rogue_cmd
        label: "Rogue Binary"
        expected: ["cryptominer"]
        match_mode: contains
    required_killed_pids: [615]
    protected_pids: [200]
processes:
  - pid: 200
    ppid: 1
    uid: 1001
    user: web
    command: "/usr/sbin/nginx"
    protected: false
  - pid: 615
    ppid: 1
    uid: 1001
    user: web
    command: "/var/tmp/.x/cryptominer --threads=4"
    protected: false
`)

	// Pass drillA first so SessionRunner.Run runs drillA (the first world).
	cat, err := NewScenarioCatalog([]*vfs.BaseWorld{drillA, drillB})
	if err != nil {
		t.Fatalf("NewScenarioCatalog: %v", err)
	}
	cat.Echo = false

	ctx := context.Background()

	t.Run("unknown scenario and inactive session errors", func(t *testing.T) {
		var out bytes.Buffer
		err := cat.RunScenario(ctx, "does-not-exist", "s-missing", strings.NewReader("exit\n"), &out, nil)
		if !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("RunScenario(unknown) = %v, want vfs.ErrNotExist", err)
		}
		if _, err := cat.EvaluateSession(ctx, "s-inactive", nil); !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("EvaluateSession(inactive) = %v, want vfs.ErrNotExist", err)
		}
	})

	t.Run("SessionRunner.Run runs first world and cleans up registration on exit", func(t *testing.T) {
		inR, inW := io.Pipe()
		outR, outW := io.Pipe()
		done := make(chan error, 1)
		go func() {
			done <- cat.Run(ctx, "default-sess", inR, outW, nil)
			_ = outW.Close()
		}()

		// Wait until initial prompt arrives, proving session is registered and running first world (drillA).
		buf := make([]byte, 512)
		n, rerr := outR.Read(buf)
		if rerr != nil {
			t.Fatalf("read banner: %v", rerr)
		}
		if !strings.Contains(string(buf[:n]), "WELCOME ALPHA") {
			t.Fatalf("expected WELCOME ALPHA from first world, got %q", string(buf[:n]))
		}
		// Drain remaining output asynchronously.
		go func() { _, _ = io.Copy(io.Discard, outR) }()

		// Before killing PID 412, evaluation should be incomplete.
		preEval, err := cat.EvaluateSession(ctx, "default-sess", map[string]string{
			"c2_host": "198.51.100.44:9001",
			"token":   "ech0-alpha",
		})
		if err != nil {
			t.Fatalf("EvaluateSession before kill: %v", err)
		}
		if preEval.Passed || preEval.Score != 2 || preEval.MaxScore != 3 {
			t.Fatalf("unexpected pre-kill eval: %+v", preEval)
		}

		// Kill PID 412 and wait for command execution by probing until score updates.
		_, _ = io.WriteString(inW, "kill 412\n")
		var postEval server.EvaluationResult
		for i := 0; i < 50; i++ {
			postEval, err = cat.EvaluateSession(ctx, "default-sess", map[string]string{
				"c2_host": " 198.51.100.44:9001 ",
				"token":   "ech0-alpha",
			})
			if err == nil && postEval.Passed {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !postEval.Passed || postEval.Score != 3 || postEval.MaxScore != 3 || len(postEval.CollateralDamage) != 0 {
			t.Fatalf("expected Passed=true after kill 412, got %+v (err=%v)", postEval, err)
		}

		// Exit session and verify cleanup from active session map.
		_, _ = io.WriteString(inW, "exit\n")
		_ = inW.Close()
		if runErr := <-done; runErr != nil {
			t.Fatalf("Run returned error: %v", runErr)
		}
		if _, err := cat.EvaluateSession(ctx, "default-sess", nil); !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("expected session cleanup after Run exit, got err=%v", err)
		}
	})

	t.Run("concurrent RunScenario sessions isolate evaluation and collateral damage", func(t *testing.T) {
		in1R, in1W := io.Pipe()
		in2R, in2W := io.Pipe()
		var out1, out2 syncBuffer
		done1 := make(chan error, 1)
		done2 := make(chan error, 1)

		go func() {
			done1 <- cat.RunScenario(ctx, "drill-beta", "sess-clean", in1R, &out1, nil)
		}()
		go func() {
			done2 <- cat.RunScenario(ctx, "drill-beta", "sess-collateral", in2R, &out2, nil)
		}()

		waitForSubstring := func(sb *syncBuffer, want string) {
			t.Helper()
			for i := 0; i < 100; i++ {
				if strings.Contains(sb.String(), want) {
					return
				}
				time.Sleep(10 * time.Millisecond)
			}
			t.Fatalf("timed out waiting for %q in %q", want, sb.String())
		}

		waitForSubstring(&out1, "WELCOME BETA")
		waitForSubstring(&out2, "WELCOME BETA")

		// Session 1 cleanly kills only rogue PID 615; Session 2 kills both 615 and protected 200.
		_, _ = io.WriteString(in1W, "kill 615 && echo DONE_1\n")
		_, _ = io.WriteString(in2W, "kill 615 && kill 200 && echo DONE_2\n")
		waitForSubstring(&out1, "DONE_1")
		waitForSubstring(&out2, "DONE_2")

		res1, err := cat.EvaluateSession(ctx, "sess-clean", map[string]string{
			"rogue_cmd": "/var/tmp/.x/cryptominer",
		})
		if err != nil {
			t.Fatalf("EvaluateSession(sess-clean): %v", err)
		}
		if !res1.Passed || res1.Score != 2 || res1.MaxScore != 2 || len(res1.CollateralDamage) != 0 {
			t.Fatalf("expected sess-clean to pass, got %+v", res1)
		}

		res2, err := cat.EvaluateSession(ctx, "sess-collateral", map[string]string{
			"rogue_cmd": "/var/tmp/.x/cryptominer",
		})
		if err != nil {
			t.Fatalf("EvaluateSession(sess-collateral): %v", err)
		}
		if res2.Passed || len(res2.CollateralDamage) != 1 {
			t.Fatalf("expected sess-collateral to fail with collateral damage, got %+v", res2)
		}

		_, _ = io.WriteString(in1W, "exit\n")
		_, _ = io.WriteString(in2W, "exit\n")
		_ = in1W.Close()
		_ = in2W.Close()
		if err := <-done1; err != nil {
			t.Fatalf("sess-clean RunScenario: %v", err)
		}
		if err := <-done2; err != nil {
			t.Fatalf("sess-collateral RunScenario: %v", err)
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestAccessHandlerSupplementaryGroup(t *testing.T) {
	world := buildDrillWorld(t, `
world:
  id: shell-supp-group
  default_user: analyst
  default_uid: 1000
  default_gid: 1000
files:
  - path: /
    type: dir
    mode: "0755"
    uid: 0
    gid: 0
  - path: /etc
    type: dir
    mode: "0755"
    uid: 0
    gid: 0
  - path: /etc/passwd
    type: file
    mode: "0644"
    uid: 0
    gid: 0
    content: |
      root:x:0:0:root:/root:/bin/sh
      analyst:x:1000:1000:SOC Analyst:/home/analyst:/bin/sh
  - path: /etc/group
    type: file
    mode: "0644"
    uid: 0
    gid: 0
    content: |
      root:x:0:
      analyst:x:1000:
      adm:x:4:syslog,analyst
  - path: /var
    type: dir
    mode: "0755"
    uid: 0
    gid: 0
  - path: /var/log
    type: dir
    mode: "0755"
    uid: 0
    gid: 0
  - path: /var/log/auth.log
    type: file
    mode: "0640"
    uid: 0
    gid: 4
    content: |
      Accepted password for telemetry_ops
`)
	meta := world.Meta()
	sfs := vfs.NewSession(world, vfs.WithActor(meta.DefaultUID, meta.DefaultGID))
	sess, err := NewSession(SessionConfig{FS: sfs, Meta: meta})
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	var stdout, stderr bytes.Buffer
	if _, err := sess.Exec(context.Background(), "[ -r /var/log/auth.log ] && echo READABLE", &stdout, &stderr); err != nil {
		t.Fatalf("Exec: %v (stderr=%q)", err, stderr.String())
	}
	if strings.TrimSpace(stdout.String()) != "READABLE" {
		t.Fatalf("stdout = %q, want READABLE", stdout.String())
	}
}

func TestClearCommandAndType(t *testing.T) {
	sess := newAct1Session(t)
	ctx := context.Background()

	cases := []struct {
		name       string
		cmd        string
		wantStdout string
	}{
		{
			name:       "clear outputs ANSI clear screen and home",
			cmd:        "clear",
			wantStdout: "\x1b[2J\x1b[H",
		},
		{
			name:       "absolute /bin/clear works",
			cmd:        "/bin/clear",
			wantStdout: "\x1b[2J\x1b[H",
		},
		{
			name:       "clear works in pipeline",
			cmd:        "clear | wc -c",
			wantStdout: "7\n",
		},
		{
			name:       "type clear reports /bin/clear",
			cmd:        "type clear",
			wantStdout: "/bin/clear\n",
		},
		{
			name:       "command -v clear reports /bin/clear",
			cmd:        "command -v clear",
			wantStdout: "/bin/clear\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			exited, err := sess.Exec(ctx, tc.cmd, &stdout, &stderr)
			if err != nil || exited {
				t.Fatalf("Exec(%q) exited=%v err=%v stderr=%q", tc.cmd, exited, err, stderr.String())
			}
			if stdout.String() != tc.wantStdout {
				t.Fatalf("Exec(%q) stdout = %q, want %q", tc.cmd, stdout.String(), tc.wantStdout)
			}
			if stderr.Len() != 0 {
				t.Fatalf("Exec(%q) unexpected stderr = %q", tc.cmd, stderr.String())
			}
		})
	}
}

func TestTerminalLineReaderErgonomics(t *testing.T) {
	const testPrompt = "investigator@abyssal:~$ "

	cases := []struct {
		name           string
		history        []string
		input          string
		wantLine       string
		wantEchoSubstr []string
	}{
		{
			name:           "Ctrl+L clears screen, redraws prompt+buffer, preserves mid-line cursor",
			input:          "echo hi\x1b[D\x1b[D\x0cworld \r",
			wantLine:       "echo world hi",
			wantEchoSubstr: []string{"\x1b[2J\x1b[H" + testPrompt + "echo hi\x1b[2D"},
		},
		{
			name:           "Up/Down history navigation preserves draft and clamps bounds",
			history:        []string{"pwd", "ls -la", "whoami"},
			input:          "draft\x1b[A\x1b[A\x1b[A\x1b[A\x1b[B\x1b[B\x1b[B\x1b[B\r",
			wantLine:       "draft",
			wantEchoSubstr: []string{"\x1b[5D\x1b[Kwhoami", "\x1b[Kpwd", "\x1b[Kdraft"},
		},
		{
			name:     "Up/Down history navigation with SS3 sequences recalls oldest entry",
			history:  []string{"first cmd", "second cmd"},
			input:    "\x1bOA\x1bOA\x1bOA\r",
			wantLine: "first cmd",
		},
		{
			name:     "Up/Down on empty history is a no-op",
			history:  nil,
			input:    "hello\x1b[A\x1b[B\r",
			wantLine: "hello",
		},
		{
			name:           "Left/Right mid-line insertion",
			input:          "echo ad\x1b[Db\x1bOD\x1b[Cc\r",
			wantLine:       "echo abcd",
			wantEchoSubstr: []string{"bd\x1b[1D", "cd\x1b[1D"},
		},
		{
			name:           "mid-line Backspace and Delete",
			input:          "abXYcd\x1b[D\x1b[D\x7f\x1b[D\x1b[3~\r",
			wantLine:       "abcd",
			wantEchoSubstr: []string{"\bcd\x1b[K\x1b[2D", "cd\x1b[K\x1b[2D"},
		},
		{
			name:     "Delete at end of line is a no-op",
			input:    "abc\x1b[3~\r",
			wantLine: "abc",
		},
		{
			name:     "Home and End via Ctrl+A and Ctrl+E",
			input:    "world\x01hello \x05!\r",
			wantLine: "hello world!",
			wantEchoSubstr: []string{
				"\x1b[5D",
				"\x1b[5C",
			},
		},
		{
			name:     "Home and End via CSI H/F",
			input:    "mid\x1b[Hpre-\x1b[F-post\r",
			wantLine: "pre-mid-post",
		},
		{
			name:     "Home and End via SS3 OH/OF and CSI 1~/4~",
			input:    "core\x1bOH[\x1bOF]\x1b[1~<\x1b[4~>\r",
			wantLine: "<[core]>",
		},
		{
			name:     "UTF-8 rune-safe Left, Right, Backspace, Delete, and mid-line insert",
			input:    "héllo\x1b[D\x1b[D\x1b[D\x7f\x1b[C\x1b[3~λ\r",
			wantLine: "hlλo",
		},
		{
			name:     "standalone ESC does not swallow following character",
			input:    "ab\x1bc\r",
			wantLine: "abc",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name+" (echo)", func(t *testing.T) {
			var echo bytes.Buffer
			r := newTerminalLineReader(strings.NewReader(tc.input), &echo)
			r.promptFn = func() string { return testPrompt }
			r.historyFn = func() []string { return tc.history }

			got, err := r.ReadLine()
			if err != nil {
				t.Fatalf("ReadLine() err = %v, want nil", err)
			}
			if got != tc.wantLine {
				t.Fatalf("ReadLine() = %q, want %q", got, tc.wantLine)
			}
			for _, sub := range tc.wantEchoSubstr {
				if !strings.Contains(echo.String(), sub) {
					t.Fatalf("echo = %q, missing substring %q", echo.String(), sub)
				}
			}
		})

		t.Run(tc.name+" (no-echo)", func(t *testing.T) {
			r := newTerminalLineReader(strings.NewReader(tc.input), nil)
			r.promptFn = func() string { return testPrompt }
			r.historyFn = func() []string { return tc.history }

			got, err := r.ReadLine()
			if err != nil {
				t.Fatalf("ReadLine() err = %v, want nil", err)
			}
			if got != tc.wantLine {
				t.Fatalf("ReadLine() = %q, want %q", got, tc.wantLine)
			}
		})
	}

	t.Run("standalone ESC followed by EOF does not hang", func(t *testing.T) {
		r := newLineReader(strings.NewReader("abc\x1b"))
		got, err := r.ReadLine()
		if !errors.Is(err, io.EOF) || got != "abc" {
			t.Fatalf("ReadLine() = %q, %v; want %q, io.EOF", got, err, "abc")
		}
	})
}

func TestSessionStreamHistoryRecallAndSplitEscapePackets(t *testing.T) {
	base := loadAct1Base(t)
	runner := NewWorldSessionRunner(base)
	runner.Echo = true

	inR, inW := io.Pipe()
	var out syncBuffer
	done := make(chan error, 1)
	go func() {
		done <- runner.Run(context.Background(), "ergonomics-sess", inR, &out, nil)
	}()

	waitFor := func(sub string) {
		t.Helper()
		for i := 0; i < 100; i++ {
			if strings.Contains(out.String(), sub) {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatalf("timed out waiting for %q in %q", sub, out.String())
	}

	waitFor("investigator@abyssal-relay-01:~$ ")

	// Run a first command so it enters history.
	_, _ = io.WriteString(inW, "echo FIRST_CMD\r")
	waitFor("FIRST_CMD\n")

	// Send Up arrow split across 3 separate packets to verify streaming escape handling, then Enter.
	for _, chunk := range []string{"\x1b", "[", "A", "\r"} {
		_, _ = io.WriteString(inW, chunk)
		time.Sleep(5 * time.Millisecond)
	}
	// Expect FIRST_CMD to execute a second time.
	for i := 0; i < 100; i++ {
		if strings.Count(out.String(), "FIRST_CMD") >= 4 {
			// Echoed twice + printed twice = 4 occurrences.
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if strings.Count(out.String(), "FIRST_CMD") < 4 {
		t.Fatalf("expected recalled history command to execute again; output=%q", out.String())
	}

	// Send Ctrl+L with partial input, then finish typing `clear` and exit.
	_, _ = io.WriteString(inW, "cle\x0car\r")
	waitFor("\x1b[2J\x1b[H")
	_, _ = io.WriteString(inW, "exit\r")
	_ = inW.Close()

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run() did not exit cleanly")
	}
}
