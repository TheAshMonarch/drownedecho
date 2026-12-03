package coreutils

import (
	"io/fs"
	"strings"
	"testing"
)

func setupNavFS(uid, gid uint32) *mockVFS {
	m := newMockVFS(uid, gid)
	m.addDir("/home/forensics", 0755, 1000, 1000)
	m.addDir("/home/forensics/sub", 0755, 1000, 1000)
	m.addDir("/root", 0700, 0, 0)
	m.addDir("/var/log", 0755, 0, 0)
	m.addDir("/opt/telemetry/vault", 0755, 1001, 1001)
	m.addFile("/opt/telemetry/vault/key.txt", []byte("vault-key\n"), 0644, 1001, 1001)
	m.addFile("/var/log/auth.log", []byte("login failed\n"), 0644, 0, 0)
	m.addFile("/var/log/.hidden.log", []byte("secret\n"), 0600, 0, 0)
	m.addFile("/home/forensics/notes.txt", []byte("hello world"), 0644, 1000, 1000)
	m.addFile("/home/forensics/locked.txt", []byte("mine\n"), 0000, 1000, 1000)
	m.addFile("/home/forensics/sub/clue.bin", []byte{0x00, 0x01, 0x02}, 0640, 1000, 1000)
	m.addFile("/root/flag.txt", []byte("FLAG{test}\n"), 0600, 0, 0)
	m.addSymlink("/home/forensics/loglink", "/var/log/auth.log")
	m.addSymlink("/home/forensics/dirlink", "/opt/telemetry/vault")
	m.addSymlink("/home/forensics/loopA", "/home/forensics/loopB")
	m.addSymlink("/home/forensics/loopB", "/home/forensics/loopA")
	return m
}

func TestPwd(t *testing.T) {
	tests := []struct {
		name    string
		cwd     string
		args    []string
		wantOut string
		wantErr string
		code    int
	}{
		{name: "root", cwd: "/", wantOut: "/\n", code: 0},
		{name: "nested", cwd: "/var/log", wantOut: "/var/log\n", code: 0},
		{name: "flag -P", cwd: "/home/forensics", args: []string{"-P"}, wantOut: "/home/forensics\n", code: 0},
		{name: "invalid flag", cwd: "/", args: []string{"-z"}, wantErr: "invalid option", code: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupNavFS(0, 0), "")
			ec.Cwd = tc.cwd
			out, errOut, code, ok := runBuiltin(ec, "pwd", tc.args...)
			if !ok {
				t.Fatalf("pwd not recognized")
			}
			if code != tc.code {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.code, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("got stderr %q, want substr %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestCd(t *testing.T) {
	tests := []struct {
		name     string
		uid      uint32
		gid      uint32
		initCwd  string
		oldpwd   string
		args     []string
		wantCwd  string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{name: "absolute", initCwd: "/", args: []string{"/var/log"}, wantCwd: "/var/log", wantCode: 0},
		{name: "relative dotdot", initCwd: "/home/forensics/sub", args: []string{"../.."}, wantCwd: "/home", wantCode: 0},
		{name: "default home", initCwd: "/", args: nil, wantCwd: "/home/forensics", wantCode: 0},
		{name: "tilde home", initCwd: "/", args: []string{"~"}, wantCwd: "/home/forensics", wantCode: 0},
		{name: "dash oldpwd", initCwd: "/var/log", oldpwd: "/home/forensics", args: []string{"-"}, wantCwd: "/home/forensics", wantOut: "/home/forensics\n", wantCode: 0},
		{name: "dash no oldpwd", initCwd: "/var/log", args: []string{"-"}, wantCwd: "/var/log", wantErr: "OLDPWD not set", wantCode: 1},
		{name: "nonexistent", initCwd: "/", args: []string{"/nope"}, wantCwd: "/", wantErr: "No such file or directory", wantCode: 1},
		{name: "not a directory", initCwd: "/", args: []string{"/var/log/auth.log"}, wantCwd: "/", wantErr: "Not a directory", wantCode: 1},
		{name: "permission denied", uid: 1000, gid: 1000, initCwd: "/", args: []string{"/root"}, wantCwd: "/", wantErr: "Permission denied", wantCode: 1},
		{name: "too many args", initCwd: "/", args: []string{"/var", "/home"}, wantCwd: "/", wantErr: "too many arguments", wantCode: 1},
		{name: "invalid flag", initCwd: "/", args: []string{"-Z"}, wantCwd: "/", wantErr: "invalid option", wantCode: 2},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := setupNavFS(tc.uid, tc.gid)
			ec, _, _ := newTestExecContext(fsys, "")
			ec.UID = tc.uid
			ec.GID = tc.gid
			ec.Cwd = tc.initCwd
			if tc.oldpwd != "" {
				ec.Env["OLDPWD"] = tc.oldpwd
			}
			out, errOut, code, ok := runBuiltin(ec, "cd", tc.args...)
			if !ok {
				t.Fatalf("cd not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if ec.Cwd != tc.wantCwd {
				t.Fatalf("got cwd %q, want %q", ec.Cwd, tc.wantCwd)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("got stderr %q, want substr %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestLs(t *testing.T) {
	tests := []struct {
		name       string
		uid, gid   uint32
		cwd        string
		args       []string
		wantSubstr []string
		omitSubstr []string
		wantErr    string
		wantCode   int
	}{
		{
			name:       "default hides dotfiles",
			cwd:        "/var/log",
			wantSubstr: []string{"auth.log"},
			omitSubstr: []string{".hidden.log"},
			wantCode:   0,
		},
		{
			name:       "-a shows dots and hidden",
			cwd:        "/var/log",
			args:       []string{"-a"},
			wantSubstr: []string{".\n", "..\n", ".hidden.log", "auth.log"},
			wantCode:   0,
		},
		{
			name:       "-la shows long format and hidden",
			cwd:        "/var/log",
			args:       []string{"-la"},
			wantSubstr: []string{"total ", "-rw-r--r--", "-rw-------", ".hidden.log", "auth.log"},
			wantCode:   0,
		},
		{
			name:       "-1 one per line",
			cwd:        "/home/forensics",
			args:       []string{"-1"},
			wantSubstr: []string{"loglink\n", "notes.txt\n", "sub\n"},
			wantCode:   0,
		},
		{
			name:       "-l symlink target",
			cwd:        "/home/forensics",
			args:       []string{"-l", "loglink"},
			wantSubstr: []string{"lrwxrwxrwx", "loglink -> /var/log/auth.log"},
			wantCode:   0,
		},
		{
			name:       "-l symlink to directory stays link",
			cwd:        "/home/forensics",
			args:       []string{"-l", "dirlink"},
			wantSubstr: []string{"lrwxrwxrwx", "dirlink -> /opt/telemetry/vault"},
			omitSubstr: []string{"key.txt"},
			wantCode:   0,
		},
		{
			name:       "-R recursive",
			cwd:        "/home/forensics",
			args:       []string{"-R"},
			wantSubstr: []string{"/home/forensics:", "sub:", "clue.bin"},
			wantCode:   0,
		},
		{
			name:     "missing path",
			cwd:      "/",
			args:     []string{"/does/not/exist"},
			wantErr:  "No such file or directory",
			wantCode: 1,
		},
		{
			name:     "permission denied",
			uid:      1000,
			gid:      1000,
			cwd:      "/",
			args:     []string{"/root"},
			wantErr:  "Permission denied",
			wantCode: 1,
		},
		{
			name:     "symlink loop",
			cwd:      "/home/forensics",
			args:     []string{"loopA"},
			wantErr:  "Too many levels of symbolic links",
			wantCode: 1,
		},
		{
			name:     "invalid flag",
			cwd:      "/",
			args:     []string{"-Z"},
			wantErr:  "invalid option",
			wantCode: 2,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := setupNavFS(tc.uid, tc.gid)
			ec, _, _ := newTestExecContext(fsys, "")
			ec.UID = tc.uid
			ec.GID = tc.gid
			ec.Cwd = tc.cwd
			args := tc.args
			if tc.name == "-R recursive" {
				args = []string{"-R", "/home/forensics"}
			}
			out, errOut, code, ok := runBuiltin(ec, "ls", args...)
			if !ok {
				t.Fatalf("ls not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stdout=%q stderr=%q)", code, tc.wantCode, out, errOut)
			}
			for _, s := range tc.wantSubstr {
				if !strings.Contains(out, s) {
					t.Fatalf("stdout %q missing %q", out, s)
				}
			}
			for _, s := range tc.omitSubstr {
				if strings.Contains(out, s) {
					t.Fatalf("stdout %q should not contain %q", out, s)
				}
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestStat(t *testing.T) {
	tests := []struct {
		name       string
		args       []string
		wantSubstr []string
		wantErr    string
		wantCode   int
	}{
		{
			name:       "regular file",
			args:       []string{"/var/log/auth.log"},
			wantSubstr: []string{"File: /var/log/auth.log", "Size: 13", "regular file", "0644/-rw-r--r--"},
			wantCode:   0,
		},
		{
			name:       "symlink without -L",
			args:       []string{"/home/forensics/loglink"},
			wantSubstr: []string{"loglink -> /var/log/auth.log", "symbolic link"},
			wantCode:   0,
		},
		{
			name:       "symlink with -L",
			args:       []string{"-L", "/home/forensics/loglink"},
			wantSubstr: []string{"regular file", "Size: 13"},
			wantCode:   0,
		},
		{
			name:     "missing file",
			args:     []string{"/missing"},
			wantErr:  "No such file or directory",
			wantCode: 1,
		},
		{
			name:     "missing operand",
			args:     nil,
			wantErr:  "missing operand",
			wantCode: 2,
		},
		{
			name:     "invalid option",
			args:     []string{"-Z", "/"},
			wantErr:  "invalid option",
			wantCode: 2,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			ec, _, _ := newTestExecContext(setupNavFS(0, 0), "")
			out, errOut, code, ok := runBuiltin(ec, "stat", tc.args...)
			if !ok {
				t.Fatalf("stat not recognized")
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

func TestFind(t *testing.T) {
	tests := []struct {
		name     string
		uid, gid uint32
		cwd      string
		args     []string
		wantOut  string
		wantErr  string
		wantCode int
	}{
		{
			name:     "name wildcard",
			cwd:      "/",
			args:     []string{"/var", "-name", "*.log"},
			wantOut:  "/var/log/.hidden.log\n/var/log/auth.log\n",
			wantCode: 0,
		},
		{
			name:     "type d maxdepth 1",
			cwd:      "/",
			args:     []string{"/home/forensics", "-maxdepth", "1", "-type", "d"},
			wantOut:  "/home/forensics\n/home/forensics/sub\n",
			wantCode: 0,
		},
		{
			name:     "type l",
			cwd:      "/home/forensics",
			args:     []string{".", "-type", "l"},
			wantOut:  "./dirlink\n./loglink\n./loopA\n./loopB\n",
			wantCode: 0,
		},
		{
			name:     "does not follow dir symlinks",
			cwd:      "/home/forensics",
			args:     []string{".", "-name", "key.txt"},
			wantOut:  "",
			wantCode: 0,
		},
		{
			name:     "maxdepth 0",
			cwd:      "/",
			args:     []string{"/var/log", "-maxdepth", "0"},
			wantOut:  "/var/log\n",
			wantCode: 0,
		},
		{
			name:     "permission denied on subdir",
			uid:      1000,
			gid:      1000,
			cwd:      "/",
			args:     []string{"/root"},
			wantOut:  "/root\n",
			wantErr:  "Permission denied",
			wantCode: 1,
		},
		{
			name:     "invalid type",
			cwd:      "/",
			args:     []string{"/", "-type", "z"},
			wantErr:  "Unknown argument to -type",
			wantCode: 2,
		},
		{
			name:     "invalid maxdepth",
			cwd:      "/",
			args:     []string{"/", "-maxdepth", "-1"},
			wantErr:  "non-negative integer",
			wantCode: 2,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := setupNavFS(tc.uid, tc.gid)
			ec, _, _ := newTestExecContext(fsys, "")
			ec.UID = tc.uid
			ec.GID = tc.gid
			ec.Cwd = tc.cwd
			out, errOut, code, ok := runBuiltin(ec, "find", tc.args...)
			if !ok {
				t.Fatalf("find not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if tc.wantOut != "" && out != tc.wantOut {
				t.Fatalf("got stdout %q, want %q", out, tc.wantOut)
			}
			if tc.name == "does not follow dir symlinks" && out != "" {
				t.Fatalf("expected empty stdout, got %q", out)
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("got stderr %q, want substr %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestChmod(t *testing.T) {
	tests := []struct {
		name     string
		uid, gid uint32
		args     []string
		target   string
		wantPerm fs.FileMode
		wantErr  string
		wantCode int
	}{
		{
			name:     "octal 755",
			args:     []string{"755", "/home/forensics/notes.txt"},
			target:   "/home/forensics/notes.txt",
			wantPerm: 0755,
			wantCode: 0,
		},
		{
			name:     "symbolic u+x,go-r",
			args:     []string{"u+x,go-r", "/home/forensics/notes.txt"},
			target:   "/home/forensics/notes.txt",
			wantPerm: 0700,
			wantCode: 0,
		},
		{
			name:     "symbolic a=rx",
			args:     []string{"a=rx", "/home/forensics/notes.txt"},
			target:   "/home/forensics/notes.txt",
			wantPerm: 0555,
			wantCode: 0,
		},
		{
			name:     "symbolic leading dash -r",
			args:     []string{"-r", "/home/forensics/notes.txt"},
			target:   "/home/forensics/notes.txt",
			wantPerm: 0200,
			wantCode: 0,
		},
		{
			name:     "invalid mode",
			args:     []string{"999", "/home/forensics/notes.txt"},
			wantErr:  "invalid mode",
			wantCode: 2,
		},
		{
			name:     "missing operand",
			args:     []string{"755"},
			wantErr:  "missing operand",
			wantCode: 2,
		},
		{
			name:     "permission denied",
			uid:      1000,
			gid:      1000,
			args:     []string{"644", "/var/log/auth.log"},
			wantErr:  "Permission denied",
			wantCode: 1,
		},
		{
			name:     "owned 0000 file succeeds",
			uid:      1000,
			gid:      1000,
			args:     []string{"600", "/home/forensics/locked.txt"},
			target:   "/home/forensics/locked.txt",
			wantPerm: 0600,
			wantCode: 0,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := setupNavFS(tc.uid, tc.gid)
			ec, _, _ := newTestExecContext(fsys, "")
			ec.UID = tc.uid
			ec.GID = tc.gid
			_, errOut, code, ok := runBuiltin(ec, "chmod", tc.args...)
			if !ok {
				t.Fatalf("chmod not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if tc.target != "" {
				info, err := fsys.Stat(t.Context(), tc.target)
				if err != nil {
					t.Fatalf("stat failed: %v", err)
				}
				if info.Mode.Perm() != tc.wantPerm {
					t.Fatalf("got perm %04o, want %04o", info.Mode.Perm(), tc.wantPerm)
				}
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestChown(t *testing.T) {
	tests := []struct {
		name     string
		uid, gid uint32
		args     []string
		target   string
		wantUID  uint32
		wantGID  uint32
		wantErr  string
		wantCode int
	}{
		{
			name:     "uid and gid",
			args:     []string{"1000:2000", "/var/log/auth.log"},
			target:   "/var/log/auth.log",
			wantUID:  1000,
			wantGID:  2000,
			wantCode: 0,
		},
		{
			name:     "uid only preserves gid",
			args:     []string{"1001", "/var/log/auth.log"},
			target:   "/var/log/auth.log",
			wantUID:  1001,
			wantGID:  0,
			wantCode: 0,
		},
		{
			name:     "gid only preserves uid",
			args:     []string{":3000", "/home/forensics/notes.txt"},
			target:   "/home/forensics/notes.txt",
			wantUID:  1000,
			wantGID:  3000,
			wantCode: 0,
		},
		{
			name:     "root name",
			args:     []string{"root:root", "/home/forensics/notes.txt"},
			target:   "/home/forensics/notes.txt",
			wantUID:  0,
			wantGID:  0,
			wantCode: 0,
		},
		{
			name:     "invalid spec",
			args:     []string{"nobody:nogroup", "/var/log/auth.log"},
			wantErr:  "invalid spec",
			wantCode: 2,
		},
		{
			name:     "missing operand",
			args:     []string{"1000"},
			wantErr:  "missing operand",
			wantCode: 2,
		},
		{
			name:     "permission denied",
			uid:      1000,
			gid:      1000,
			args:     []string{"1000:1000", "/var/log/auth.log"},
			wantErr:  "Permission denied",
			wantCode: 1,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			fsys := setupNavFS(tc.uid, tc.gid)
			ec, _, _ := newTestExecContext(fsys, "")
			ec.UID = tc.uid
			ec.GID = tc.gid
			_, errOut, code, ok := runBuiltin(ec, "chown", tc.args...)
			if !ok {
				t.Fatalf("chown not recognized")
			}
			if code != tc.wantCode {
				t.Fatalf("got code %d, want %d (stderr=%q)", code, tc.wantCode, errOut)
			}
			if tc.target != "" {
				info, err := fsys.Stat(t.Context(), tc.target)
				if err != nil {
					t.Fatalf("stat failed: %v", err)
				}
				if info.UID != tc.wantUID || info.GID != tc.wantGID {
					t.Fatalf("got %d:%d, want %d:%d", info.UID, info.GID, tc.wantUID, tc.wantGID)
				}
			}
			if tc.wantErr != "" && !strings.Contains(errOut, tc.wantErr) {
				t.Fatalf("stderr %q missing %q", errOut, tc.wantErr)
			}
		})
	}
}

func TestLsPasswdGroupResolution(t *testing.T) {
	m := setupNavFS(1000, 1000)
	m.addFile("/etc/passwd", []byte("root:x:0:0:root:/root:/bin/sh\ninvestigator:x:1000:1000::/home/investigator:/bin/sh\nsonar_svc:x:1001:1001::/opt/telemetry:/bin/false\n"), 0644, 0, 0)
	m.addFile("/etc/group", []byte("root:x:0:\ninvestigator:x:1000:\nsonar_svc:x:1001:investigator\n"), 0644, 0, 0)
	m.addFile("/opt/telemetry/vault/unknown.bin", []byte("x"), 0644, 2042, 2043)

	ec, _, _ := newTestExecContext(m, "")
	ec.UID = 1000
	ec.GID = 1000
	ec.User = "investigator"

	out, errOut, code, _ := runBuiltin(ec, "ls", "-l", "/opt/telemetry/vault")
	if code != 0 {
		t.Fatalf("ls -l failed: code=%d stderr=%q", code, errOut)
	}
	for _, want := range []string{"sonar_svc", "2042", "2043"} {
		if !strings.Contains(out, want) {
			t.Fatalf("ls -l output %q missing %q", out, want)
		}
	}

	out, errOut, code, _ = runBuiltin(ec, "ls", "-l", "/home/forensics/notes.txt")
	if code != 0 {
		t.Fatalf("ls -l notes.txt failed: code=%d stderr=%q", code, errOut)
	}
	if !strings.Contains(out, "investigator") {
		t.Fatalf("ls -l output %q expected resolved owner investigator", out)
	}
}

func TestCdNilSetCwd(t *testing.T) {
	ec, _, _ := newTestExecContext(setupNavFS(0, 0), "")
	ec.SetCwd = nil
	ec.Cwd = "/"
	_, errOut, code, _ := runBuiltin(ec, "cd", "/var/log")
	if code != 0 || errOut != "" {
		t.Fatalf("cd with nil SetCwd failed: code=%d stderr=%q", code, errOut)
	}
}
