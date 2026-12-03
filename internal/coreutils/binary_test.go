package coreutils

import (
	"strings"
	"testing"
)

func setupBinaryFS() *mockVFS {
	m := newMockVFS(0, 0)
	m.addDir("/bin", 0755, 0, 0)
	m.addFile("/bin/payload.bin", []byte{
		0x00, 0x01, 'a', 'b', 'c', 0x00,
		'S', 'E', 'C', 'R', 'E', 'T', '_', 'K', 'E', 'Y', 0x00,
		0xff, 'o', 'k', '!', '?', '1', '2',
	}, 0644, 0, 0)
	m.addFile("/bin/hello.txt", []byte("Hello, World!\n"), 0644, 0, 0)
	m.addFile("/bin/hello.b64", []byte("SGVsbG8sIFdvcmxkIQo=\n"), 0644, 0, 0)
	m.addFile("/bin/bad.b64", []byte("%%%not-base64%%%"), 0644, 0, 0)
	return m
}

func TestStrings(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "default min 4", args: []string{"/bin/payload.bin"}, wantOut: "SECRET_KEY\nok!?12\n", wantCode: 0},
		{name: "-n 3", args: []string{"-n", "3", "/bin/payload.bin"}, wantOut: "abc\nSECRET_KEY\nok!?12\n", wantCode: 0},
		{name: "-8 shorthand", args: []string{"-8", "/bin/payload.bin"}, wantOut: "SECRET_KEY\n", wantCode: 0},
		{name: "stdin pipe", stdin: "\x00\x01ping\x00\x02pong123\x00", args: []string{"-n", "5"}, wantOut: "pong123\n", wantCode: 0},
		{name: "invalid -n", args: []string{"-n", "0"}, wantErr: "invalid minimum", wantCode: 2},
		{name: "missing file", args: []string{"/nope"}, wantErr: "No such file or directory", wantCode: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupBinaryFS(), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "strings", tc.args...)
			if !ok {
				t.Fatalf("strings not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestXxd(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{
			name:     "standard dump",
			args:     []string{"/bin/hello.txt"},
			wantOut:  "00000000: 4865 6c6c 6f2c 2057 6f72 6c64 210a       Hello, World!.\n",
			wantCode: 0,
		},
		{
			name:     "exact 16-byte abyssal header",
			stdin:    "ABYS\x00\x01\xff\xfe\x00OVERRID",
			wantOut:  "00000000: 4142 5953 0001 fffe 004f 5645 5252 4944  ABYS.....OVERRID\n",
			wantCode: 0,
		},
		{
			name:     "-l 5",
			args:     []string{"-l", "5", "/bin/hello.txt"},
			wantOut:  "00000000: 4865 6c6c 6f                             Hello\n",
			wantCode: 0,
		},
		{
			name:     "-p plain",
			args:     []string{"-p", "/bin/hello.txt"},
			wantOut:  "48656c6c6f2c20576f726c64210a\n",
			wantCode: 0,
		},
		{
			name:     "-lp combined",
			stdin:    "ABCDEF",
			args:     []string{"-pl4"},
			wantOut:  "41424344\n",
			wantCode: 0,
		},
		{
			name:     "invalid -l",
			args:     []string{"-l", "-1"},
			wantErr:  "invalid length",
			wantCode: 2,
		},
		{
			name:     "missing file",
			args:     []string{"/missing"},
			wantErr:  "No such file or directory",
			wantCode: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupBinaryFS(), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "xxd", tc.args...)
			if !ok {
				t.Fatalf("xxd not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestBase64(t *testing.T) {
	longInput := strings.Repeat("A", 60) // 80 base64 chars -> wraps at 76
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "encode file", args: []string{"/bin/hello.txt"}, wantOut: "SGVsbG8sIFdvcmxkIQo=\n", wantCode: 0},
		{name: "decode file", args: []string{"-d", "/bin/hello.b64"}, wantOut: "Hello, World!\n", wantCode: 0},
		{name: "encode wrap 76", stdin: longInput, wantOut: strings.Repeat("QUFB", 19) + "\nQUFB\n", wantCode: 0},
		{name: "decode wrapped stdin", stdin: strings.Repeat("QUFB", 19) + "\nQUFB\n", args: []string{"-d"}, wantOut: longInput, wantCode: 0},
		{name: "invalid base64", args: []string{"-d", "/bin/bad.b64"}, wantErr: "invalid input", wantCode: 1},
		{name: "invalid flag", args: []string{"-z"}, wantErr: "invalid option", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupBinaryFS(), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "base64", tc.args...)
			if !ok {
				t.Fatalf("base64 not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}
