package coreutils

import (
	"context"
	"strings"
	"testing"
)

type testSockets []Socket

func (s testSockets) ListSockets(context.Context) ([]Socket, error) { return s, nil }

func TestNetworkBuiltins(t *testing.T) {
	sockets := testSockets{
		{Proto: "tcp", LocalAddr: "0.0.0.0:22", RemoteAddr: "0.0.0.0:*", State: "LISTEN", PID: 412, Program: "abyssal-exfil"},
		{Proto: "udp", LocalAddr: "0.0.0.0:53", RemoteAddr: "0.0.0.0:*", State: "UNCONN", PID: 7, Program: "dns"},
		{Proto: "tcp", LocalAddr: "10.0.0.1:4444", RemoteAddr: "10.0.0.2:50000", State: "ESTAB", PID: 9, Program: "shell"},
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
		{"netstat process", "netstat", []string{"-tunap"}, "412/abyssal-exfil", "", 0},
		{"netstat tcp listen", "netstat", []string{"-tlpn"}, "abyssal-exfil", "dns", 0},
		{"netstat udp", "netstat", []string{"-u"}, "UNCONN", "abyssal-exfil", 0},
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
