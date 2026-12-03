package coreutils

import (
	"context"
	"strings"
	"testing"
	"time"
)

func setupProcManager(uid uint32) *mockProcessManager {
	t0 := time.Date(2026, 11, 15, 10, 0, 0, 0, time.UTC)
	return &mockProcessManager{
		uid: uid,
		procs: []Process{
			{PID: 1, PPID: 0, UID: 0, User: "root", TTY: "?", State: "Ss", Start: t0, Command: "/sbin/init"},
			{PID: 42, PPID: 1, UID: 1000, User: "forensics", TTY: "pts/0", State: "S+", Start: t0.Add(5 * time.Minute), Command: "/usr/bin/beacon --stealth"},
			{PID: 412, PPID: 1, UID: 1000, User: "investigator", TTY: "?", State: "S", Start: t0.Add(6 * time.Minute), Command: "/opt/telemetry/sonar-daemon"},
		},
	}
}

func TestPs(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		nilProcs   bool
		wantSubstr []string
		wantErr    string
		wantCode   int
	}{
		{
			name:       "ps aux",
			args:       []string{"aux"},
			wantSubstr: []string{"USER", "%CPU", "/sbin/init", "/usr/bin/beacon --stealth"},
			wantCode:   0,
		},
		{
			name:       "ps -ef",
			args:       []string{"-ef"},
			wantSubstr: []string{"UID", "PPID", "CMD", "42", "/usr/bin/beacon --stealth"},
			wantCode:   0,
		},
		{
			name:       "ps default",
			args:       nil,
			wantSubstr: []string{"PID TTY", "42 pts/0"},
			wantCode:   0,
		},
		{
			name:     "nil process manager",
			nilProcs: true,
			wantErr:  "unavailable",
			wantCode: 1,
		},
		{
			name:     "invalid option",
			args:     []string{"-Z"},
			wantErr:  "invalid option",
			wantCode: 2,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(newMockVFS(0, 0), "")
			if !tc.nilProcs {
				ec.Procs = setupProcManager(0)
			}
			out, errOut, code, ok := runBuiltin(ec, "ps", tc.args...)
			if !ok {
				t.Fatalf("ps not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			for _, s := range tc.wantSubstr {
				if !strings.Contains(out, s) {
					t.Fatalf("stdout %q missing %q", out, s)
				}
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestKill(t *testing.T) {
	tests := []struct {
		name       string
		uid        uint32
		args       []string
		wantKilled []killRecord
		wantErr    string
		wantCode   int
	}{
		{name: "default SIGTERM", args: []string{"412"}, wantKilled: []killRecord{{PID: 412, Signal: 15}}, wantCode: 0},
		{name: "-TERM", args: []string{"-TERM", "42"}, wantKilled: []killRecord{{PID: 42, Signal: 15}}, wantCode: 0},
		{name: "-KILL", args: []string{"-KILL", "42"}, wantKilled: []killRecord{{PID: 42, Signal: 9}}, wantCode: 0},
		{name: "-SIGKILL", args: []string{"-SIGKILL", "412"}, wantKilled: []killRecord{{PID: 412, Signal: 9}}, wantCode: 0},
		{name: "-9", args: []string{"-9", "412"}, wantKilled: []killRecord{{PID: 412, Signal: 9}}, wantCode: 0},
		{name: "-0 probe", args: []string{"-0", "412"}, wantKilled: []killRecord{{PID: 412, Signal: 0}}, wantCode: 0},
		{name: "-15", args: []string{"-15", "42"}, wantKilled: []killRecord{{PID: 42, Signal: 15}}, wantCode: 0},
		{name: "-s KILL", args: []string{"-s", "KILL", "42"}, wantKilled: []killRecord{{PID: 42, Signal: 9}}, wantCode: 0},
		{name: "-s TERM", args: []string{"-s", "TERM", "412"}, wantKilled: []killRecord{{PID: 412, Signal: 15}}, wantCode: 0},
		{name: "multiple pids", args: []string{"-9", "42", "412"}, wantKilled: []killRecord{{PID: 42, Signal: 9}, {PID: 412, Signal: 9}}, wantCode: 0},
		{name: "unknown pid", args: []string{"999"}, wantErr: "kill: (999) - No such process", wantCode: 1},
		{name: "permission denied", uid: 1000, args: []string{"-9", "1"}, wantErr: "kill: (1) - Operation not permitted", wantCode: 1},
		{name: "mixed valid and missing pid", uid: 1000, args: []string{"-9", "412", "999"}, wantKilled: []killRecord{{PID: 412, Signal: 9}}, wantErr: "kill: (999) - No such process", wantCode: 1},
		{name: "invalid signal", args: []string{"-BOGUS", "42"}, wantErr: "invalid signal", wantCode: 2},
		{name: "missing pid", args: []string{"-9"}, wantErr: "usage", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			pm := setupProcManager(tc.uid)
			ec, _, _ := newTestExecContext(newMockVFS(tc.uid, tc.uid), "")
			ec.UID = tc.uid
			ec.Procs = pm
			_, errOut, code, ok := runBuiltin(ec, "kill", tc.args...)
			if !ok {
				t.Fatalf("kill not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if len(tc.wantKilled) > 0 {
				if len(pm.killed) != len(tc.wantKilled) {
					t.Fatalf("got killed=%+v, want %+v", pm.killed, tc.wantKilled)
				}
				for i, want := range tc.wantKilled {
					if pm.killed[i] != want {
						t.Fatalf("killed[%d]=%+v, want %+v", i, pm.killed[i], want)
					}
				}
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestEnvIdWhoamiDateHistory(t *testing.T) {
	t.Run("env", func(t *testing.T) {
		ec, _, _ := newTestExecContext(newMockVFS(0, 0), "")
		out, _, code, ok := runBuiltin(ec, "env")
		if !ok || code != 0 {
			t.Fatalf("env failed: ok=%v code=%d", ok, code)
		}
		want := "HOME=/home/forensics\nPATH=/bin:/usr/bin\nUSER=forensics\n"
		if out != want {
			t.Fatalf("got %q, want %q", out, want)
		}
		_, errOut, code, _ := runBuiltin(ec, "env", "-z")
		if code != 2 || !strings.Contains(errOut, "invalid option") {
			t.Fatalf("expected code 2 on invalid option, got %d (%q)", code, errOut)
		}
	})

	t.Run("id", func(t *testing.T) {
		ec, _, _ := newTestExecContext(newMockVFS(1000, 1000), "")
		ec.UID = 1000
		ec.GID = 1000
		ec.User = "forensics"

		tests := []struct {
			args    []string
			wantOut string
			wantErr string
			code    int
		}{
			{args: nil, wantOut: "uid=1000(forensics) gid=1000(forensics) groups=1000(forensics)\n", code: 0},
			{args: []string{"-u"}, wantOut: "1000\n", code: 0},
			{args: []string{"-un"}, wantOut: "forensics\n", code: 0},
			{args: []string{"-g"}, wantOut: "1000\n", code: 0},
			{args: []string{"-gn"}, wantOut: "forensics\n", code: 0},
			{args: []string{"-ug"}, wantErr: "more than one", code: 2},
			{args: []string{"-n"}, wantErr: "default format", code: 2},
			{args: []string{"ghost"}, wantErr: "no such user", code: 1},
		}
		for _, tc := range tests {
			out, errOut, code, ok := runBuiltin(ec, "id", tc.args...)
			if !ok || code != tc.code {
				t.Fatalf("id %v: code=%d want=%d stderr=%q", tc.args, code, tc.code, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("id %v: got %q, want %q", tc.args, out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("id %v: stderr %q missing %q", tc.args, errOut, tc.wantErr)
			}
		}
	})

	t.Run("whoami", func(t *testing.T) {
		ec, _, _ := newTestExecContext(newMockVFS(1000, 1000), "")
		ec.UID = 1000
		ec.User = "forensics"
		out, _, code, ok := runBuiltin(ec, "whoami")
		if !ok || code != 0 || out != "forensics\n" {
			t.Fatalf("got (%q, %d, %v)", out, code, ok)
		}
		_, errOut, code, _ := runBuiltin(ec, "whoami", "extra")
		if code != 2 || !strings.Contains(errOut, "extra operand") {
			t.Fatalf("expected code 2, got %d (%q)", code, errOut)
		}
	})

	t.Run("date", func(t *testing.T) {
		ec, _, _ := newTestExecContext(newMockVFS(0, 0), "")
		out, _, code, ok := runBuiltin(ec, "date")
		if !ok || code != 0 || out != "Sun Nov 15 14:30:00 EST 2026\n" {
			t.Fatalf("date default got (%q, %d, %v)", out, code, ok)
		}
		out, _, code, _ = runBuiltin(ec, "date", "-u")
		if code != 0 || out != "Sun Nov 15 19:30:00 UTC 2026\n" {
			t.Fatalf("date -u got (%q, %d)", out, code)
		}
		out, _, code, _ = runBuiltin(ec, "date", "-u", "+%Y-%m-%dT%H:%M:%SZ")
		if code != 0 || out != "2026-11-15T19:30:00Z\n" {
			t.Fatalf("date -u +fmt got (%q, %d)", out, code)
		}
		_, errOut, code, _ := runBuiltin(ec, "date", "-z")
		if code != 2 || !strings.Contains(errOut, "invalid option") {
			t.Fatalf("expected code 2, got %d (%q)", code, errOut)
		}
	})

	t.Run("history", func(t *testing.T) {
		ec, _, _ := newTestExecContext(newMockVFS(0, 0), "")
		ec.History = []string{"ls -la", "cd /var/log", "grep -i error auth.log"}
		out, _, code, ok := runBuiltin(ec, "history")
		if !ok || code != 0 {
			t.Fatalf("history failed: ok=%v code=%d", ok, code)
		}
		want := "    1  ls -la\n    2  cd /var/log\n    3  grep -i error auth.log\n"
		if out != want {
			t.Fatalf("got %q, want %q", out, want)
		}
		out, _, code, _ = runBuiltin(ec, "history", "2")
		if code != 0 || out != "    2  cd /var/log\n    3  grep -i error auth.log\n" {
			t.Fatalf("history 2 got (%q, %d)", out, code)
		}
		_, errOut, code, _ := runBuiltin(ec, "history", "abc")
		if code != 2 || !strings.Contains(errOut, "numeric argument") {
			t.Fatalf("expected code 2, got %d (%q)", code, errOut)
		}
	})
}

func TestDispatchBuiltinAllAndNilSafety(t *testing.T) {
	all25 := []string{
		"ls", "cd", "pwd", "stat", "find", "chmod", "chown",
		"cat", "head", "tail", "grep", "sort", "uniq", "cut", "wc",
		"strings", "xxd", "base64",
		"ps", "kill", "env", "id", "whoami", "date", "history",
	}
	for _, cmd := range all25 {
		if _, ok := DispatchBuiltin(context.Background(), nil, cmd, nil); !ok {
			t.Fatalf("DispatchBuiltin did not recognize %q", cmd)
		}
	}
	if code, ok := DispatchBuiltin(context.Background(), nil, "not_a_builtin", nil); ok || code != 0 {
		t.Fatalf("expected (0, false) for unknown command, got (%d, %v)", code, ok)
	}
}

func TestIdWithPasswdAndGroup(t *testing.T) {
	m := newMockVFS(1000, 1000)
	m.addFile("/etc/passwd", []byte("root:x:0:0:root:/root:/bin/sh\ninvestigator:x:1000:1000::/home/investigator:/bin/sh\nsonar_svc:x:1001:1001::/opt/telemetry:/bin/false\n"), 0644, 0, 0)
	m.addFile("/etc/group", []byte("root:x:0:\ninvestigator:x:1000:\nsonar_svc:x:1001:investigator\n"), 0644, 0, 0)

	ec, _, _ := newTestExecContext(m, "")
	ec.UID = 1000
	ec.GID = 1000
	ec.User = "investigator"

	tests := []struct {
		name    string
		args    []string
		wantOut string
		wantErr string
		code    int
	}{
		{
			name:    "default with supplementary group",
			args:    nil,
			wantOut: "uid=1000(investigator) gid=1000(investigator) groups=1000(investigator),1001(sonar_svc)\n",
			code:    0,
		},
		{
			name:    "-G numeric groups",
			args:    []string{"-G"},
			wantOut: "1000 1001\n",
			code:    0,
		},
		{
			name:    "-Gn group names",
			args:    []string{"-Gn"},
			wantOut: "investigator sonar_svc\n",
			code:    0,
		},
		{
			name:    "target user from /etc/passwd",
			args:    []string{"sonar_svc"},
			wantOut: "uid=1001(sonar_svc) gid=1001(sonar_svc) groups=1001(sonar_svc)\n",
			code:    0,
		},
		{
			name:    "unknown user",
			args:    []string{"nobody"},
			wantErr: "no such user",
			code:    1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			out, errOut, code, _ := runBuiltin(ec, "id", tc.args...)
			if code != tc.code {
				t.Fatalf("code=%d want=%d stderr=%q", code, tc.code, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestInvalidOptionConsistent(t *testing.T) {
	cmds := []string{
		"ls", "cd", "pwd", "stat", "find", "chmod", "chown",
		"cat", "head", "tail", "grep", "sort", "uniq", "cut", "wc",
		"strings", "xxd", "base64",
		"ps", "env", "id", "whoami", "date", "history",
	}
	for _, cmd := range cmds {
		t.Run(cmd, func(t *testing.T) {
			ec, _, _ := newTestExecContext(newMockVFS(0, 0), "")
			_, errOut, code, ok := runBuiltin(ec, cmd, "-z")
			if !ok {
				t.Fatalf("%s not recognized", cmd)
			}
			if code != 2 {
				t.Fatalf("%s -z: got code %d, want 2 (stderr=%q)", cmd, code, errOut)
			}
			wantOpt := cmd + ": invalid option -- 'z'"
			wantHelp := "Try '" + cmd + " --help' for more information."
			if !strings.Contains(errOut, wantOpt) {
				t.Fatalf("%s -z: stderr %q missing %q", cmd, errOut, wantOpt)
			}
			if !strings.Contains(errOut, wantHelp) {
				t.Fatalf("%s -z: stderr %q missing %q", cmd, errOut, wantHelp)
			}
		})
	}
}

type cancellingReader struct {
	cancel context.CancelFunc
	calls  int
}

func (r *cancellingReader) Read(p []byte) (int, error) {
	r.calls++
	if r.calls >= 2 && r.cancel != nil {
		r.cancel()
	}
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestContextCancellation(t *testing.T) {
	m := newMockVFS(0, 0)
	m.addDir("/deep/a/b", 0755, 0, 0)
	m.addFile("/deep/a/b/log.txt", []byte("line\n"), 0644, 0, 0)
	m.addFile("/big.bin", []byte(strings.Repeat("ABCD\n", 5000)), 0644, 0, 0)

	t.Run("pre-cancelled commands", func(t *testing.T) {
		cases := []struct {
			cmd  string
			args []string
		}{
			{"find", []string{"/deep"}},
			{"grep", []string{"-r", "line", "/deep"}},
			{"cat", []string{"/big.bin"}},
			{"ls", []string{"-R", "/deep"}},
			{"xxd", []string{"/big.bin"}},
			{"strings", []string{"/big.bin"}},
			{"base64", []string{"/big.bin"}},
			{"ps", nil},
			{"history", nil},
		}
		for _, tc := range cases {
			ctx, cancel := context.WithCancel(context.Background())
			cancel()
			ec, _, _ := newTestExecContext(m, "")
			ec.Procs = setupProcManager(0)
			ec.History = []string{"ls"}
			_, _, code, _ := runBuiltinCtx(ctx, ec, tc.cmd, tc.args...)
			if code != 130 && code != 1 {
				t.Fatalf("%s with cancelled ctx: got code %d, want 130 or 1", tc.cmd, code)
			}
		}
	})

	t.Run("mid-stream stdin cancellation", func(t *testing.T) {
		for _, cmd := range []string{"cat", "grep", "xxd", "strings", "base64"} {
			ctx, cancel := context.WithCancel(context.Background())
			ec, _, _ := newTestExecContext(m, "")
			ec.Stdin = &cancellingReader{cancel: cancel}
			var args []string
			if cmd == "grep" {
				args = []string{"a"}
			}
			_, _, code, _ := runBuiltinCtx(ctx, ec, cmd, args...)
			if code != 130 && code != 1 {
				t.Fatalf("%s mid-stream cancel: got code %d, want 130 or 1", cmd, code)
			}
		}
	})
}
