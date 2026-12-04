package coreutils

import (
	"context"
	"strings"
	"testing"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

type testSockets []Socket

func (s testSockets) ListSockets(context.Context) ([]Socket, error) { return s, nil }

func TestNetworkBuiltins(t *testing.T) {
	sockets := testSockets{
		{Proto: "tcp", LocalAddr: "0.0.0.0:22", RemoteAddr: "0.0.0.0:*", State: "LISTEN", PID: 412, Program: "abyssal-exfil"},
		{Proto: "udp", LocalAddr: "0.0.0.0:53", RemoteAddr: "0.0.0.0:*", State: "UNCONN", PID: 7, Program: "dns"},
		{Proto: "tcp", LocalAddr: "10.0.0.1:4444", RemoteAddr: "10.0.0.2:50000", State: "ESTAB", PID: 9, Program: "shell"},
		{Proto: "tcp", LocalAddr: "10.44.0.12:8443", RemoteAddr: "", State: "LISTEN", PID: 247, Program: "sonar-daemon"},
		{Proto: "tcp", LocalAddr: "[::]:443", RemoteAddr: "", State: "LISTEN", PID: 0, Program: ""},
	}
	tests := []struct {
		name, cmd    string
		args         []string
		want, absent string
		code         int
	}{
		{"ss combined", "ss", []string{"-tunap"}, "users:((\"abyssal-exfil\",pid=412))", "", 0},
		{"ss listening", "ss", []string{"-tlpn"}, "LISTEN", "UNCONN", 0},
		{"ss udp", "ss", []string{"-u"}, "udp", "tcp", 0},
		{"ss all", "ss", []string{"-an"}, "ESTAB", "users:", 0},
		{"ss empty remote ipv4", "ss", []string{"-tlpn"}, "0.0.0.0:*", "", 0},
		{"ss empty remote ipv6 and pid0", "ss", []string{"-tlpn"}, "[::]:*", "pid=0", 0},
		{"ss unexpected arg after double dash", "ss", []string{"--", "extra"}, "unexpected argument 'extra'", "", 2},
		{"netstat process", "netstat", []string{"-tunap"}, "412/abyssal-exfil", "", 0},
		{"netstat tcp listen", "netstat", []string{"-tlpn"}, "abyssal-exfil", "dns", 0},
		{"netstat udp", "netstat", []string{"-u"}, "UNCONN", "abyssal-exfil", 0},
		{"netstat empty remote and pid0", "netstat", []string{"-tlpn"}, "0.0.0.0:*", "0/", 0},
		{"invalid", "ss", []string{"-z"}, "invalid option", "", 2},
		{"nil sockets", "netstat", nil, "Proto", "", 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out, errOut strings.Builder
			ec := &ExecContext{Stdout: &out, Stderr: &errOut, Sockets: sockets}
			if tt.name == "nil sockets" {
				ec.Sockets = nil
			}
			code, ok := DispatchBuiltin(context.Background(), ec, tt.cmd, tt.args)
			if !ok || code != tt.code {
				t.Fatalf("DispatchBuiltin = (%d,%v), want (%d,true); stderr=%q", code, ok, tt.code, errOut.String())
			}
			got := out.String() + errOut.String()
			if !strings.Contains(got, tt.want) {
				t.Errorf("output %q missing %q", got, tt.want)
			}
			if tt.absent != "" && strings.Contains(got, tt.absent) {
				t.Errorf("output %q unexpectedly contains %q", got, tt.absent)
			}
		})
	}
}

func TestCoreutilsSupplementaryGroupAccess(t *testing.T) {
	w, err := vfs.LoadWorldYAML([]byte(`
world:
  id: coreutils-supp-group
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
      outsider:x:1005:1005:Outsider:/home/outsider:/bin/sh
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
      2099-11-15T04:18:33Z Accepted password for telemetry_ops from 203.0.113.77
`))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}

	ctx := context.Background()
	analystFS := vfs.NewSession(w, vfs.WithActor(1000, 1000))
	for _, cmd := range []string{"cat", "grep"} {
		var out, errOut strings.Builder
		ec := &ExecContext{FS: analystFS, Stdout: &out, Stderr: &errOut, UID: 1000, GID: 1000, User: "analyst", Cwd: "/"}
		args := []string{"/var/log/auth.log"}
		if cmd == "grep" {
			args = []string{"telemetry_ops", "/var/log/auth.log"}
		}
		code, ok := DispatchBuiltin(ctx, ec, cmd, args)
		if !ok || code != 0 || !strings.Contains(out.String(), "203.0.113.77") {
			t.Fatalf("analyst %s = (%d,%v) out=%q err=%q", cmd, code, ok, out.String(), errOut.String())
		}
	}

	outsiderFS := vfs.NewSession(w, vfs.WithActor(1005, 1005))
	for _, cmd := range []string{"cat", "grep"} {
		var out, errOut strings.Builder
		ec := &ExecContext{FS: outsiderFS, Stdout: &out, Stderr: &errOut, UID: 1005, GID: 1005, User: "outsider", Cwd: "/"}
		args := []string{"/var/log/auth.log"}
		if cmd == "grep" {
			args = []string{"telemetry_ops", "/var/log/auth.log"}
		}
		code, ok := DispatchBuiltin(ctx, ec, cmd, args)
		wantCode := 1
		if cmd == "grep" {
			wantCode = 2
		}
		if !ok || code != wantCode || !strings.Contains(errOut.String(), "Permission denied") {
			t.Fatalf("outsider %s = (%d,%v) out=%q err=%q", cmd, code, ok, out.String(), errOut.String())
		}
	}
}
