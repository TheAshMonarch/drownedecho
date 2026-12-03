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
		name     string
		uid      uint32
		args     []string
		wantSig  int
		wantPID  int
		wantErr  string
		wantCode int
	}{
		{name: "default SIGTERM", args: []string{"42"}, wantSig: 15, wantPID: 42, wantCode: 0},
		{name: "-TERM", args: []string{"-TERM", "42"}, wantSig: 15, wantPID: 42, wantCode: 0},
		{name: "-KILL", args: []string{"-KILL", "42"}, wantSig: 9, wantPID: 42, wantCode: 0},
		{name: "-9", args: []string{"-9", "42"}, wantSig: 9, wantPID: 42, wantCode: 0},
		{name: "-15", args: []string{"-15", "42"}, wantSig: 15, wantPID: 42, wantCode: 0},
		{name: "-s KILL", args: []string{"-s", "KILL", "42"}, wantSig: 9, wantPID: 42, wantCode: 0},
		{name: "unknown pid", args: []string{"999"}, wantErr: "No such process", wantCode: 1},
		{name: "permission denied", uid: 1000, args: []string{"-9", "1"}, wantErr: "Operation not permitted", wantCode: 1},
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
			if tc.wantPID != 0 {
				if len(pm.killed) != 1 || pm.killed[0].PID != tc.wantPID || pm.killed[0].Signal != tc.wantSig {
					t.Fatalf("got killed=%+v, want pid=%d sig=%d", pm.killed, tc.wantPID, tc.wantSig)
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
