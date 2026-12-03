package coreutils

import (
	"strings"
	"testing"
)

func setupTextFS(uid, gid uint32) *mockVFS {
	m := newMockVFS(uid, gid)
	m.addDir("/logs", 0755, 0, 0)
	m.addDir("/logs/sub", 0755, 0, 0)
	m.addDir("/logs/private", 0700, 0, 0)
	m.addFile("/logs/a.txt", []byte("alpha\nbeta\ngamma\n"), 0644, 0, 0)
	m.addFile("/logs/b.txt", []byte("one\ntwo"), 0644, 0, 0)
	m.addFile("/logs/nums.txt", []byte("10\n2\n100\n2\n20\n"), 0644, 0, 0)
	m.addFile("/logs/dup.txt", []byte("a\na\nb\nc\nc\nc\nd\n"), 0644, 0, 0)
	m.addFile("/logs/csv.txt", []byte("id,user,role\n1,alice,admin\n2,bob,guest\nnodelim\n"), 0644, 0, 0)
	m.addFile("/logs/app.log", []byte("INFO boot\nError: timeout\nwarn: retry\nERROR: fatal\n"), 0644, 0, 0)
	m.addFile("/logs/sub/deep.log", []byte("Error: deep\n"), 0644, 0, 0)
	m.addFile("/logs/secret.txt", []byte("topsecret\n"), 0600, 0, 0)
	m.addFile("/logs/locked.txt", []byte("locked\n"), 0000, 1000, 1000)
	m.addFile("/logs/private/inside.txt", []byte("hidden\n"), 0644, 0, 0)
	m.addSymlink("/logs/link.txt", "/logs/a.txt")
	return m
}

func TestCat(t *testing.T) {
	tests := []struct {
		name     string
		uid, gid uint32
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "single file", args: []string{"/logs/a.txt"}, wantOut: "alpha\nbeta\ngamma\n", wantCode: 0},
		{name: "follows symlink", args: []string{"/logs/link.txt"}, wantOut: "alpha\nbeta\ngamma\n", wantCode: 0},
		{name: "stdin", stdin: "piped\n", args: nil, wantOut: "piped\n", wantCode: 0},
		{name: "-n multi file", args: []string{"-n", "/logs/b.txt", "/logs/a.txt"}, wantOut: "     1\tone\n     2\ttwo     3\talpha\n     4\tbeta\n     5\tgamma\n", wantCode: 0},
		{name: "directory error", args: []string{"/logs"}, wantErr: "Is a directory", wantCode: 1},
		{name: "missing file", args: []string{"/logs/missing"}, wantErr: "No such file or directory", wantCode: 1},
		{name: "permission denied", uid: 1000, gid: 1000, args: []string{"/logs/secret.txt"}, wantErr: "Permission denied", wantCode: 1},
		{name: "0000 owned file denied", uid: 1000, gid: 1000, args: []string{"/logs/locked.txt"}, wantErr: "cat: /logs/locked.txt: Permission denied", wantCode: 1},
		{name: "unreadable parent dir", uid: 1000, gid: 1000, args: []string{"/logs/private/inside.txt"}, wantErr: "cat: /logs/private/inside.txt: Permission denied", wantCode: 1},
		{name: "invalid flag", args: []string{"-z"}, wantErr: "invalid option", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(tc.uid, tc.gid), tc.stdin)
			ec.UID = tc.uid
			ec.GID = tc.gid
			out, errOut, code, ok := runBuiltin(ec, "cat", tc.args...)
			if !ok {
				t.Fatalf("cat not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestHead(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "default 10 from stdin", stdin: "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n12\n", wantOut: "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n", wantCode: 0},
		{name: "-n 2", args: []string{"-n", "2", "/logs/a.txt"}, wantOut: "alpha\nbeta\n", wantCode: 0},
		{name: "-1 shorthand", args: []string{"-1", "/logs/a.txt"}, wantOut: "alpha\n", wantCode: 0},
		{name: "multi file headers", args: []string{"-n1", "/logs/a.txt", "/logs/b.txt"}, wantOut: "==> /logs/a.txt <==\nalpha\n\n==> /logs/b.txt <==\none\n", wantCode: 0},
		{name: "invalid count", args: []string{"-n", "abc"}, wantErr: "invalid number of lines", wantCode: 2},
		{name: "missing file", args: []string{"/no"}, wantErr: "No such file or directory", wantCode: 1},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(0, 0), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "head", tc.args...)
			if !ok {
				t.Fatalf("head not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestTail(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "default 10 from stdin", stdin: "1\n2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n", wantOut: "2\n3\n4\n5\n6\n7\n8\n9\n10\n11\n", wantCode: 0},
		{name: "-n 2", args: []string{"-n", "2", "/logs/a.txt"}, wantOut: "beta\ngamma\n", wantCode: 0},
		{name: "-n +2", args: []string{"-n", "+2", "/logs/a.txt"}, wantOut: "beta\ngamma\n", wantCode: 0},
		{name: "-1 shorthand", args: []string{"-1", "/logs/b.txt"}, wantOut: "two", wantCode: 0},
		{name: "multi file", args: []string{"-n1", "/logs/a.txt", "/logs/b.txt"}, wantOut: "==> /logs/a.txt <==\ngamma\n\n==> /logs/b.txt <==\ntwo", wantCode: 0},
		{name: "invalid count", args: []string{"-n", "xyz"}, wantErr: "invalid number of lines", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(0, 0), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "tail", tc.args...)
			if !ok {
				t.Fatalf("tail not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestGrep(t *testing.T) {
	tests := []struct {
		name     string
		uid, gid uint32
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "basic match", args: []string{"Error", "/logs/app.log"}, wantOut: "Error: timeout\n", wantCode: 0},
		{name: "-i -n", args: []string{"-in", "error", "/logs/app.log"}, wantOut: "2:Error: timeout\n4:ERROR: fatal\n", wantCode: 0},
		{name: "-v invert", args: []string{"-iv", "error", "/logs/app.log"}, wantOut: "INFO boot\nwarn: retry\n", wantCode: 0},
		{name: "-c count", args: []string{"-ic", "error", "/logs/app.log"}, wantOut: "2\n", wantCode: 0},
		{name: "-E extended alternation", args: []string{"-E", "INFO|warn", "/logs/app.log"}, wantOut: "INFO boot\nwarn: retry\n", wantCode: 0},
		{name: "BRE pipe literal", args: []string{"INFO|warn", "/logs/app.log"}, wantOut: "", wantCode: 1},
		{name: "-r recursive", args: []string{"-rn", "Error", "/logs/sub"}, wantOut: "/logs/sub/deep.log:1:Error: deep\n", wantCode: 0},
		{name: "multi file prefix", args: []string{"alpha", "/logs/a.txt", "/logs/b.txt"}, wantOut: "/logs/a.txt:alpha\n", wantCode: 0},
		{name: "missing file exit 2", args: []string{"alpha", "/logs/missing"}, wantErr: "grep: /logs/missing: No such file or directory", wantCode: 2},
		{name: "match plus missing file exit 2", args: []string{"alpha", "/logs/a.txt", "/logs/missing"}, wantOut: "/logs/a.txt:alpha\n", wantErr: "grep: /logs/missing: No such file or directory", wantCode: 2},
		{name: "permission denied exit 2", uid: 1000, gid: 1000, args: []string{"locked", "/logs/locked.txt"}, wantErr: "grep: /logs/locked.txt: Permission denied", wantCode: 2},
		{name: "stdin pipe", stdin: "foo\nbar\nbaz\n", args: []string{"^ba"}, wantOut: "bar\nbaz\n", wantCode: 0},
		{name: "dir without -r", args: []string{"Error", "/logs"}, wantErr: "Is a directory", wantCode: 2},
		{name: "invalid regex", args: []string{"-E", "[unclosed", "/logs/app.log"}, wantErr: "invalid regular expression", wantCode: 2},
		{name: "missing pattern", args: nil, wantErr: "usage", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(tc.uid, tc.gid), tc.stdin)
			ec.UID = tc.uid
			ec.GID = tc.gid
			out, errOut, code, ok := runBuiltin(ec, "grep", tc.args...)
			if !ok {
				t.Fatalf("grep not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, out, errOut)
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

func TestSort(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "lexicographic stdin", stdin: "c\na\nb\n", wantOut: "a\nb\nc\n", wantCode: 0},
		{name: "-r reverse", stdin: "a\nc\nb\n", args: []string{"-r"}, wantOut: "c\nb\na\n", wantCode: 0},
		{name: "-n numeric", args: []string{"-n", "/logs/nums.txt"}, wantOut: "2\n2\n10\n20\n100\n", wantCode: 0},
		{name: "-rnu combined", args: []string{"-rnu", "/logs/nums.txt"}, wantOut: "100\n20\n10\n2\n", wantCode: 0},
		{name: "invalid flag", args: []string{"-Z"}, wantErr: "invalid option", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(0, 0), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "sort", tc.args...)
			if !ok {
				t.Fatalf("sort not recognized")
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

func TestUniq(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "default", args: []string{"/logs/dup.txt"}, wantOut: "a\nb\nc\nd\n", wantCode: 0},
		{name: "-c count", args: []string{"-c", "/logs/dup.txt"}, wantOut: "      2 a\n      1 b\n      3 c\n      1 d\n", wantCode: 0},
		{name: "-d duplicates", args: []string{"-d", "/logs/dup.txt"}, wantOut: "a\nc\n", wantCode: 0},
		{name: "-u unique only", args: []string{"-u", "/logs/dup.txt"}, wantOut: "b\nd\n", wantCode: 0},
		{name: "-du empty", stdin: "x\nx\ny\n", args: []string{"-du"}, wantOut: "", wantCode: 0},
		{name: "invalid flag", args: []string{"-Z"}, wantErr: "invalid option", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(0, 0), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "uniq", tc.args...)
			if !ok {
				t.Fatalf("uniq not recognized")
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

func TestCut(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "-d , -f 2", args: []string{"-d", ",", "-f", "2", "/logs/csv.txt"}, wantOut: "user\nalice\nbob\nnodelim\n", wantCode: 0},
		{name: "-s suppresses no-delim", args: []string{"-s", "-d,", "-f1,3", "/logs/csv.txt"}, wantOut: "id,role\n1,admin\n2,guest\n", wantCode: 0},
		{name: "range 2-", stdin: "a:b:c:d\n", args: []string{"-d:", "-f2-"}, wantOut: "b:c:d\n", wantCode: 0},
		{name: "range -2", stdin: "a:b:c:d\n", args: []string{"-d:", "-f-2"}, wantOut: "a:b\n", wantCode: 0},
		{name: "missing -f", args: []string{"-d", ","}, wantErr: "specify a list of fields", wantCode: 2},
		{name: "multi-char -d", args: []string{"-d", "::", "-f", "1"}, wantErr: "single character", wantCode: 2},
		{name: "invalid range", args: []string{"-f", "5-2"}, wantErr: "invalid field", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(0, 0), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "cut", tc.args...)
			if !ok {
				t.Fatalf("cut not recognized")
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

func TestWc(t *testing.T) {
	tests := []struct {
		name     string
		stdin    string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "stdin -l", stdin: "a\nb\nc\n", args: []string{"-l"}, wantOut: "3\n", wantCode: 0},
		{name: "stdin -w", stdin: "hello world  foo\n", args: []string{"-w"}, wantOut: "3\n", wantCode: 0},
		{name: "stdin -c", stdin: "abcd", args: []string{"-c"}, wantOut: "4\n", wantCode: 0},
		{name: "default multi-file", args: []string{"/logs/a.txt", "/logs/b.txt"}, wantOut: "      3       3      17 /logs/a.txt\n      1       2       7 /logs/b.txt\n      4       5      24 total\n", wantCode: 0},
		{name: "missing file", args: []string{"/missing"}, wantErr: "No such file or directory", wantCode: 1},
		{name: "invalid flag", args: []string{"-Z"}, wantErr: "invalid option", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupTextFS(0, 0), tc.stdin)
			out, errOut, code, ok := runBuiltin(ec, "wc", tc.args...)
			if !ok {
				t.Fatalf("wc not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}
