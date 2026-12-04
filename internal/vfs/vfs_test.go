package vfs_test

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func loadAct1World(t *testing.T) *vfs.BaseWorld {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "worlds", "act1.yaml"))
	if err != nil {
		t.Fatalf("read act1.yaml: %v", err)
	}
	w, err := vfs.LoadWorldYAML(data)
	if err != nil {
		t.Fatalf("LoadWorldYAML(act1.yaml): %v", err)
	}
	return w
}

func readAllFile(t *testing.T, ctx context.Context, fsys vfs.FileSystem, p string) string {
	t.Helper()
	rc, err := fsys.Open(ctx, p, os.O_RDONLY, 0)
	if err != nil {
		t.Fatalf("Open(%q, O_RDONLY): %v", p, err)
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatalf("ReadAll(%q): %v", p, err)
	}
	return string(b)
}

func writeNewFile(t *testing.T, ctx context.Context, fsys vfs.FileSystem, p string, data []byte, perm fs.FileMode) {
	t.Helper()
	f, err := fsys.Open(ctx, p, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
	if err != nil {
		t.Fatalf("Open(%q, O_CREATE): %v", p, err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		t.Fatalf("Write(%q): %v", p, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("Close(%q): %v", p, err)
	}
}

func TestWorldYAMLDecodingAndDefaults(t *testing.T) {
	t.Run("act1 manifest", func(t *testing.T) {
		raw, err := os.ReadFile(filepath.Join("..", "..", "worlds", "act1.yaml"))
		if err != nil {
			t.Fatalf("read act1.yaml: %v", err)
		}
		w, err := vfs.DecodeWorldYAML(strings.NewReader(string(raw)))
		if err != nil {
			t.Fatalf("DecodeWorldYAML: %v", err)
		}
		meta := w.Meta()
		if meta.ID != "act1-abyssal-relay" || meta.Hostname != "abyssal-relay-01" {
			t.Fatalf("unexpected meta: %+v", meta)
		}
		if meta.DefaultUID != 1000 || meta.DefaultGID != 1000 || meta.DefaultUser != "investigator" {
			t.Fatalf("unexpected default actor: %+v", meta)
		}
		if meta.Env["HOME"] != "/home/investigator" {
			t.Fatalf("unexpected HOME env: %q", meta.Env["HOME"])
		}

		// Meta() must return a defensive copy of Env.
		meta.Env["HOME"] = "/hijacked"
		if got := w.Meta().Env["HOME"]; got != "/home/investigator" {
			t.Fatalf("Meta().Env mutated base world: got %q", got)
		}

		s := vfs.NewSession(w)
		ctx := context.Background()

		// Sticky mode 1777 on /tmp.
		tmpInfo, err := s.Stat(ctx, "/tmp")
		if err != nil {
			t.Fatalf("Stat(/tmp): %v", err)
		}
		if tmpInfo.Mode&fs.ModeSticky == 0 || tmpInfo.Mode.Perm() != 0777 {
			t.Fatalf("expected sticky 1777 on /tmp, got %v", tmpInfo.Mode)
		}

		// Base64 binary artifact.
		bin := readAllFile(t, ctx, s, "/var/spool/telemetry/exfil_chunk.bin")
		if !strings.Contains(bin, "OVERRIDE_TOKEN=ECH0-7749-DROWNED") {
			t.Fatalf("decoded base64 artifact missing override token: %q", bin)
		}

		// Processes.
		procs, err := s.ListProcesses(ctx)
		if err != nil {
			t.Fatalf("ListProcesses: %v", err)
		}
		if len(procs) != 5 {
			t.Fatalf("expected 5 processes, got %d", len(procs))
		}
	})

	t.Run("empty manifest defaults", func(t *testing.T) {
		w, err := vfs.BuildBaseWorld(&vfs.WorldManifest{})
		if err != nil {
			t.Fatalf("BuildBaseWorld empty: %v", err)
		}
		meta := w.Meta()
		if meta.Hostname != "localhost" || meta.DefaultUser != "root" || meta.HomeDir != "/" {
			t.Fatalf("unexpected defaults: %+v", meta)
		}
		if !meta.BootTime.Equal(time.Unix(0, 0).UTC()) {
			t.Fatalf("unexpected default boot time: %v", meta.BootTime)
		}
		s := vfs.NewSession(w)
		root, err := s.Stat(context.Background(), "/")
		if err != nil || root.Type != vfs.NodeDir {
			t.Fatalf("expected root dir, got %+v err=%v", root, err)
		}
	})

	t.Run("invalid manifests", func(t *testing.T) {
		if _, err := vfs.DecodeWorldYAML(nil); !errors.Is(err, vfs.ErrInvalid) {
			t.Fatalf("DecodeWorldYAML(nil) = %v, want ErrInvalid", err)
		}
		if _, err := vfs.BuildBaseWorld(nil); !errors.Is(err, vfs.ErrInvalid) {
			t.Fatalf("BuildBaseWorld(nil) = %v, want ErrInvalid", err)
		}

		cases := []struct {
			name    string
			yaml    string
			wantErr error
		}{
			{
				name: "bad yaml syntax",
				yaml: "world:\n  id: [unclosed\n",
			},
			{
				name: "bad octal mode",
				yaml: "files:\n  - path: /bad\n    type: file\n    mode: \"0888\"\n",
			},
			{
				name: "non-numeric mode",
				yaml: "files:\n  - path: /bad\n    type: file\n    mode: \"rwxr-xr-x\"\n",
			},
			{
				name: "bad base64",
				yaml: "files:\n  - path: /bad\n    type: file\n    content_base64: \"!!!not-valid-b64!!!\"\n",
			},
			{
				name:    "unknown node type",
				yaml:    "files:\n  - path: /fifo\n    type: fifo\n",
				wantErr: vfs.ErrInvalid,
			},
			{
				name:    "missing hook ID",
				yaml:    "hooks:\n  - kind: narrative\n    trigger: kill\n",
				wantErr: vfs.ErrInvalid,
			},
			{
				name:    "invalid PID zero",
				yaml:    "processes:\n  - pid: 0\n    command: /bin/init\n",
				wantErr: vfs.ErrInvalid,
			},
			{
				name:    "invalid PID negative",
				yaml:    "processes:\n  - pid: -12\n    command: /bin/init\n",
				wantErr: vfs.ErrInvalid,
			},
			{
				name:    "file as parent directory",
				yaml:    "files:\n  - path: /a\n    type: file\n  - path: /a/b\n    type: file\n",
				wantErr: vfs.ErrNotDir,
			},
			{
				name:    "dir overwritten by file",
				yaml:    "files:\n  - path: /a/b\n    type: file\n  - path: /a\n    type: file\n",
				wantErr: vfs.ErrIsDir,
			},
		}

		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				_, err := vfs.LoadWorldYAML([]byte(tc.yaml))
				if err == nil {
					t.Fatalf("expected error for %s, got nil", tc.name)
				}
				if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
					t.Fatalf("got error %v, want %v", err, tc.wantErr)
				}
			})
		}
	})
}

func TestStatLstatReadDirDefensiveCopyPermissionsAndContext(t *testing.T) {
	w := loadAct1World(t)
	s1 := vfs.NewSession(w) // default actor UID 1000
	s2 := vfs.NewSession(w)
	rootSess := vfs.NewSession(w, vfs.WithActor(0, 0))
	ctx := context.Background()

	t.Run("Stat vs Lstat", func(t *testing.T) {
		st, err := s1.Stat(ctx, "/etc/relay/vault")
		if err != nil {
			t.Fatalf("Stat symlink: %v", err)
		}
		if st.Type != vfs.NodeDir || st.Name != "vault" {
			t.Fatalf("Stat(/etc/relay/vault) = %+v, want dir", st)
		}

		lst, err := s1.Lstat(ctx, "/etc/relay/vault")
		if err != nil {
			t.Fatalf("Lstat symlink: %v", err)
		}
		if lst.Type != vfs.NodeSymlink || lst.Target != "/opt/telemetry/vault" {
			t.Fatalf("Lstat(/etc/relay/vault) = %+v, want symlink to /opt/telemetry/vault", lst)
		}
	})

	t.Run("defensive copy isolation and shallow children", func(t *testing.T) {
		rootNode, err := s1.Stat(ctx, "/")
		if err != nil {
			t.Fatalf("Stat(/): %v", err)
		}
		etcChild := rootNode.Children["etc"]
		if etcChild == nil {
			t.Fatalf("expected etc in root.Children")
		}
		if etcChild.Children != nil {
			t.Fatalf("expected child.Children == nil for shallow clone, got %v", etcChild.Children)
		}
		etcChild.Mode = 0000
		etcChild.Content = []byte("corrupted")
		delete(rootNode.Children, "etc")
		rootNode.Mode = 0000

		etcFresh, err := s2.Stat(ctx, "/etc")
		if err != nil || etcFresh.Mode != 0755 {
			t.Fatalf("sibling session affected by mutation: %+v err=%v", etcFresh, err)
		}

		passwd, err := s1.Stat(ctx, "/etc/passwd")
		if err != nil {
			t.Fatalf("Stat(/etc/passwd): %v", err)
		}
		origLen := len(passwd.Content)
		passwd.Content[0] = 'X'
		passwd.Mode = 0777

		passwd2, err := s2.Stat(ctx, "/etc/passwd")
		if err != nil {
			t.Fatalf("Stat(/etc/passwd) s2: %v", err)
		}
		if len(passwd2.Content) != origLen || passwd2.Content[0] == 'X' || passwd2.Mode != 0644 {
			t.Fatalf("file mutation leaked into base world/sibling")
		}

		entries, err := s1.ReadDir(ctx, "/etc")
		if err != nil {
			t.Fatalf("ReadDir(/etc): %v", err)
		}
		for _, e := range entries {
			e.Mode = 0000
			if len(e.Content) > 0 {
				e.Content[0] = '!'
			}
		}
		entries2, err := s2.ReadDir(ctx, "/etc")
		if err != nil {
			t.Fatalf("ReadDir(/etc) s2: %v", err)
		}
		for _, e := range entries2 {
			if e.Mode == 0000 {
				t.Fatalf("ReadDir mutation leaked for %s", e.Name)
			}
		}
	})

	t.Run("sorted ReadDir and errors", func(t *testing.T) {
		entries, err := s1.ReadDir(ctx, "/etc")
		if err != nil {
			t.Fatalf("ReadDir(/etc): %v", err)
		}
		var names []string
		for _, e := range entries {
			names = append(names, e.Name)
		}
		want := []string{"group", "hostname", "hosts", "passwd", "relay"}
		if strings.Join(names, ",") != strings.Join(want, ",") {
			t.Fatalf("ReadDir(/etc) = %v, want %v", names, want)
		}

		if _, err := s1.ReadDir(ctx, "/etc/passwd"); !errors.Is(err, vfs.ErrNotDir) {
			t.Fatalf("ReadDir(file) = %v, want ErrNotDir", err)
		}
		if _, err := s1.Stat(ctx, "/does/not/exist"); !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("Stat(missing) = %v, want ErrNotExist", err)
		}
		if _, err := s1.Lstat(ctx, "/does/not/exist"); !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("Lstat(missing) = %v, want ErrNotExist", err)
		}
	})

	t.Run("permissions UID 1000 vs root UID 0", func(t *testing.T) {
		if _, err := s1.Open(ctx, "/opt/telemetry/vault/relay_key.enc", os.O_RDONLY, 0); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Open 0000 as UID 1000 = %v, want ErrPermission", err)
		}
		if _, err := s1.Open(ctx, "/etc/passwd", os.O_WRONLY, 0); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Open /etc/passwd O_WRONLY as UID 1000 = %v, want ErrPermission", err)
		}
		// Root bypasses 0000 and 0644 restrictions.
		key := readAllFile(t, ctx, rootSess, "/opt/telemetry/vault/relay_key.enc")
		if !strings.Contains(key, "RELAY_KEY=ECHO-DROWNED-7749-ABYSSAL") {
			t.Fatalf("root read unexpected relay_key.enc: %q", key)
		}

		// UID 1001 cannot read UID 1000 mode 0600 file or mode 0750 dir.
		other := vfs.NewSession(w, vfs.WithActor(1001, 1001))
		if _, err := other.Open(ctx, "/home/investigator/.bash_history", os.O_RDONLY, 0); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("UID 1001 reading 0600 file = %v, want ErrPermission", err)
		}
		if _, err := other.ReadDir(ctx, "/home/investigator"); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("UID 1001 ReadDir 0750 = %v, want ErrPermission", err)
		}
	})

	t.Run("context cancellation", func(t *testing.T) {
		cctx, cancel := context.WithCancel(context.Background())
		cancel()

		checks := []struct {
			name string
			fn   func() error
		}{
			{"Stat", func() error { _, err := s1.Stat(cctx, "/"); return err }},
			{"Lstat", func() error { _, err := s1.Lstat(cctx, "/"); return err }},
			{"ReadDir", func() error { _, err := s1.ReadDir(cctx, "/"); return err }},
			{"Open", func() error { _, err := s1.Open(cctx, "/etc/passwd", os.O_RDONLY, 0); return err }},
			{"Mkdir", func() error { return s1.Mkdir(cctx, "/tmp/x", 0755) }},
			{"Chmod", func() error { return s1.Chmod(cctx, "/home/investigator/README.txt", 0600) }},
			{"Chown", func() error { return rootSess.Chown(cctx, "/etc/passwd", 0, 0) }},
			{"Remove", func() error { return s1.Remove(cctx, "/home/investigator/README.txt") }},
			{"ListProcesses", func() error { _, err := s1.ListProcesses(cctx); return err }},
			{"Kill", func() error { return s1.Kill(cctx, 412, 0) }},
		}
		for _, chk := range checks {
			if err := chk.fn(); !errors.Is(err, context.Canceled) {
				t.Errorf("%s canceled ctx = %v, want context.Canceled", chk.name, err)
			}
		}
	})
}

func TestPathNormalizationAndSymlinks(t *testing.T) {
	yamlFixture := `
world:
  id: symlink-test
  default_uid: 0
  default_gid: 0
files:
  - path: /dir
    type: dir
    mode: "0755"
  - path: /dir/sub
    type: dir
    mode: "0755"
  - path: /dir/sub/target.txt
    type: file
    mode: "0644"
    content: "ok"
  - path: /tmp
    type: dir
    mode: "1777"
  - path: /tmp/rel_file
    type: symlink
    target: ../dir/sub/target.txt
  - path: /tmp/rel_dir
    type: symlink
    target: ../dir/sub
  - path: /tmp/dangling
    type: symlink
    target: /tmp/newfile
  - path: /tmp/dangling_missing_parent
    type: symlink
    target: /no_such_dir/newfile
  - path: /tmp/loop_a
    type: symlink
    target: /tmp/loop_b
  - path: /tmp/loop_b
    type: symlink
    target: /tmp/loop_a
  - path: /tmp/c8_1
    type: symlink
    target: /tmp/c8_2
  - path: /tmp/c8_2
    type: symlink
    target: /tmp/c8_3
  - path: /tmp/c8_3
    type: symlink
    target: /tmp/c8_4
  - path: /tmp/c8_4
    type: symlink
    target: /tmp/c8_5
  - path: /tmp/c8_5
    type: symlink
    target: /tmp/c8_6
  - path: /tmp/c8_6
    type: symlink
    target: /tmp/c8_7
  - path: /tmp/c8_7
    type: symlink
    target: /tmp/c8_8
  - path: /tmp/c8_8
    type: symlink
    target: /dir/sub/target.txt
  - path: /tmp/c9_0
    type: symlink
    target: /tmp/c8_1
  - path: /tmp/dc8_1
    type: symlink
    target: /tmp/dc8_2
  - path: /tmp/dc8_2
    type: symlink
    target: /tmp/dc8_3
  - path: /tmp/dc8_3
    type: symlink
    target: /tmp/dc8_4
  - path: /tmp/dc8_4
    type: symlink
    target: /tmp/dc8_5
  - path: /tmp/dc8_5
    type: symlink
    target: /tmp/dc8_6
  - path: /tmp/dc8_6
    type: symlink
    target: /tmp/dc8_7
  - path: /tmp/dc8_7
    type: symlink
    target: /tmp/dc8_8
  - path: /tmp/dc8_8
    type: symlink
    target: /tmp/dc8_created
  - path: /tmp/dc9_0
    type: symlink
    target: /tmp/dc8_1
`
	w, err := vfs.LoadWorldYAML([]byte(yamlFixture))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	ctx := context.Background()

	t.Run("path traversal clamping", func(t *testing.T) {
		s := vfs.NewSession(w)
		paths := []struct {
			input    string
			wantName string
		}{
			{"/../../dir/sub/target.txt", "target.txt"},
			{"../../../", "/"},
			{"", "/"},
			{".", "/"},
			{"dir/./sub/../sub/target.txt", "target.txt"},
		}
		for _, tc := range paths {
			st, err := s.Stat(ctx, tc.input)
			if err != nil {
				t.Fatalf("Stat(%q): %v", tc.input, err)
			}
			if st.Name != tc.wantName {
				t.Fatalf("Stat(%q).Name = %q, want %q", tc.input, st.Name, tc.wantName)
			}
		}
	})

	t.Run("relative and intermediate symlinks", func(t *testing.T) {
		s := vfs.NewSession(w)
		if got := readAllFile(t, ctx, s, "/tmp/rel_file"); got != "ok" {
			t.Fatalf("rel_file = %q, want ok", got)
		}
		if got := readAllFile(t, ctx, s, "/tmp/rel_dir/target.txt"); got != "ok" {
			t.Fatalf("rel_dir/target.txt = %q, want ok", got)
		}
	})

	t.Run("act1 intermediate symlink", func(t *testing.T) {
		act1 := loadAct1World(t)
		s := vfs.NewSession(act1)
		if err := s.Chmod(ctx, "/opt/telemetry/vault/relay_key.enc", 0400); err != nil {
			t.Fatalf("Chmod: %v", err)
		}
		got := readAllFile(t, ctx, s, "/etc/relay/vault/relay_key.enc")
		if !strings.Contains(got, "RELAY_KEY=ECHO-DROWNED-7749-ABYSSAL") {
			t.Fatalf("unexpected content via /etc/relay/vault: %q", got)
		}
	})

	t.Run("dangling symlinks read, O_CREATE, O_EXCL", func(t *testing.T) {
		s := vfs.NewSession(w)

		if _, err := s.Stat(ctx, "/tmp/dangling"); !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("Stat(dangling) = %v, want ErrNotExist", err)
		}
		if _, err := s.Open(ctx, "/tmp/dangling", os.O_RDONLY, 0); !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("Open(dangling, O_RDONLY) = %v, want ErrNotExist", err)
		}
		if _, err := s.Open(ctx, "/tmp/dangling", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644); !errors.Is(err, vfs.ErrExist) {
			t.Fatalf("Open(dangling, O_CREATE|O_EXCL) = %v, want ErrExist", err)
		}

		// O_CREATE without O_EXCL through dangling symlink creates target, preserving symlink.
		f, err := s.Open(ctx, "/tmp/dangling", os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatalf("Open(dangling, O_CREATE|O_WRONLY): %v", err)
		}
		if _, err := f.Write([]byte("created-via-link")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}

		lst, err := s.Lstat(ctx, "/tmp/dangling")
		if err != nil || lst.Type != vfs.NodeSymlink {
			t.Fatalf("expected /tmp/dangling to remain symlink, got %+v err=%v", lst, err)
		}
		if got := readAllFile(t, ctx, s, "/tmp/newfile"); got != "created-via-link" {
			t.Fatalf("/tmp/newfile = %q, want created-via-link", got)
		}
		if got := readAllFile(t, ctx, s, "/tmp/dangling"); got != "created-via-link" {
			t.Fatalf("/tmp/dangling = %q, want created-via-link", got)
		}

		// Dangling symlink whose target parent directory does not exist.
		if _, err := s.Open(ctx, "/tmp/dangling_missing_parent", os.O_CREATE|os.O_WRONLY, 0644); !errors.Is(err, vfs.ErrNotExist) {
			t.Fatalf("Open(dangling_missing_parent, O_CREATE) = %v, want ErrNotExist", err)
		}
	})

	t.Run("symlink loop and depth 8 vs 9", func(t *testing.T) {
		s := vfs.NewSession(w)
		if got := readAllFile(t, ctx, s, "/tmp/c8_1"); got != "ok" {
			t.Fatalf("depth 8 read = %q, want ok", got)
		}
		if _, err := s.Stat(ctx, "/tmp/c9_0"); !errors.Is(err, vfs.ErrSymlinkLoop) {
			t.Fatalf("depth 9 Stat = %v, want ErrSymlinkLoop", err)
		}
		if _, err := s.Open(ctx, "/tmp/loop_a", os.O_RDONLY, 0); !errors.Is(err, vfs.ErrSymlinkLoop) {
			t.Fatalf("loop_a Open = %v, want ErrSymlinkLoop", err)
		}

		// Dangling chain of depth 8 succeeds with O_CREATE; depth 9 fails with ErrSymlinkLoop.
		f, err := s.Open(ctx, "/tmp/dc8_1", os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatalf("dangling depth 8 O_CREATE: %v", err)
		}
		_, _ = f.Write([]byte("eight"))
		if err := f.Close(); err != nil {
			t.Fatalf("Close dc8_1: %v", err)
		}
		if got := readAllFile(t, ctx, s, "/tmp/dc8_created"); got != "eight" {
			t.Fatalf("dc8_created = %q, want eight", got)
		}
		if _, err := s.Open(ctx, "/tmp/dc9_0", os.O_CREATE|os.O_WRONLY, 0644); !errors.Is(err, vfs.ErrSymlinkLoop) {
			t.Fatalf("dangling depth 9 O_CREATE = %v, want ErrSymlinkLoop", err)
		}
	})
}

func TestOpenSemantics(t *testing.T) {
	yamlFixture := `
world:
  id: open-test
  default_uid: 1000
  default_gid: 1000
files:
  - path: /work
    type: dir
    mode: "0755"
    uid: 1000
    gid: 1000
  - path: /work/data.txt
    type: file
    mode: "0644"
    uid: 1000
    gid: 1000
    content: "hello world"
  - path: /proc/uptime
    type: dynamic
    mode: "0444"
    hook_id: proc_uptime
hooks:
  - id: proc_uptime
    kind: proc_dynamic
    trigger: read
`
	w, err := vfs.LoadWorldYAML([]byte(yamlFixture))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	ctx := context.Background()

	t.Run("O_WRONLY overwrite at offset 0 and extend", func(t *testing.T) {
		s := vfs.NewSession(w)
		f, err := s.Open(ctx, "/work/data.txt", os.O_WRONLY, 0)
		if err != nil {
			t.Fatalf("Open O_WRONLY: %v", err)
		}
		if _, err := f.Read(make([]byte, 4)); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Read on O_WRONLY = %v, want ErrPermission", err)
		}
		if _, err := f.Write([]byte("XY")); err != nil {
			t.Fatalf("Write XY: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := readAllFile(t, ctx, s, "/work/data.txt"); got != "XYllo world" {
			t.Fatalf("got %q, want %q", got, "XYllo world")
		}

		// Extend past EOF.
		f2, err := s.Open(ctx, "/work/data.txt", os.O_WRONLY, 0)
		if err != nil {
			t.Fatalf("Open O_WRONLY 2: %v", err)
		}
		if _, err := f2.Write([]byte("0123456789ABCDEF")); err != nil {
			t.Fatalf("Write extend: %v", err)
		}
		if err := f2.Close(); err != nil {
			t.Fatalf("Close 2: %v", err)
		}
		if got := readAllFile(t, ctx, s, "/work/data.txt"); got != "0123456789ABCDEF" {
			t.Fatalf("got %q, want %q", got, "0123456789ABCDEF")
		}
	})

	t.Run("O_RDWR offset and O_APPEND", func(t *testing.T) {
		s := vfs.NewSession(w)
		f, err := s.Open(ctx, "/work/data.txt", os.O_RDWR, 0)
		if err != nil {
			t.Fatalf("Open O_RDWR: %v", err)
		}
		buf := make([]byte, 6)
		if n, err := f.Read(buf); err != nil || n != 6 || string(buf) != "hello " {
			t.Fatalf("Read = %q (%d, %v), want %q", string(buf), n, err, "hello ")
		}
		if _, err := f.Write([]byte("EARTH")); err != nil {
			t.Fatalf("Write EARTH: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := readAllFile(t, ctx, s, "/work/data.txt"); got != "hello EARTH" {
			t.Fatalf("got %q, want %q", got, "hello EARTH")
		}

		// O_APPEND always appends to end.
		fa, err := s.Open(ctx, "/work/data.txt", os.O_RDWR|os.O_APPEND, 0)
		if err != nil {
			t.Fatalf("Open O_RDWR|O_APPEND: %v", err)
		}
		buf2 := make([]byte, 5)
		if _, err := fa.Read(buf2); err != nil {
			t.Fatalf("Read O_APPEND: %v", err)
		}
		if _, err := fa.Write([]byte("!")); err != nil {
			t.Fatalf("Write O_APPEND: %v", err)
		}
		if err := fa.Close(); err != nil {
			t.Fatalf("Close O_APPEND: %v", err)
		}
		if got := readAllFile(t, ctx, s, "/work/data.txt"); got != "hello EARTH!" {
			t.Fatalf("got %q, want %q", got, "hello EARTH!")
		}
	})

	t.Run("O_TRUNC, O_CREATE, O_EXCL, dir, dynamic, closed", func(t *testing.T) {
		s := vfs.NewSession(w)
		f, err := s.Open(ctx, "/work/data.txt", os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			t.Fatalf("Open O_TRUNC: %v", err)
		}
		if _, err := f.Write([]byte("hi")); err != nil {
			t.Fatalf("Write: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if got := readAllFile(t, ctx, s, "/work/data.txt"); got != "hi" {
			t.Fatalf("O_TRUNC got %q, want hi", got)
		}

		if _, err := s.Open(ctx, "/work/data.txt", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0644); !errors.Is(err, vfs.ErrExist) {
			t.Fatalf("O_CREATE|O_EXCL existing = %v, want ErrExist", err)
		}
		if _, err := s.Open(ctx, "/work", os.O_RDONLY, 0); !errors.Is(err, vfs.ErrIsDir) {
			t.Fatalf("Open dir = %v, want ErrIsDir", err)
		}

		root := vfs.NewSession(w, vfs.WithActor(0, 0))
		if _, err := root.Open(ctx, "/proc/uptime", os.O_WRONLY, 0); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Open dynamic O_WRONLY = %v, want ErrPermission", err)
		}

		ro, err := s.Open(ctx, "/work/data.txt", os.O_RDONLY, 0)
		if err != nil {
			t.Fatalf("Open O_RDONLY: %v", err)
		}
		if _, err := ro.Write([]byte("x")); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Write on O_RDONLY = %v, want ErrPermission", err)
		}
		if err := ro.Close(); err != nil {
			t.Fatalf("Close ro: %v", err)
		}
		if err := ro.Close(); err != nil {
			t.Fatalf("double Close ro = %v, want nil", err)
		}
		if _, err := ro.Read(make([]byte, 1)); !errors.Is(err, vfs.ErrInvalid) {
			t.Fatalf("Read on closed = %v, want ErrInvalid", err)
		}
		if _, err := ro.Write([]byte("x")); !errors.Is(err, vfs.ErrInvalid) {
			t.Fatalf("Write on closed = %v, want ErrInvalid", err)
		}
	})
}

func TestSessionQuotaAccounting(t *testing.T) {
	big600K := strings.Repeat("A", 600*1024)
	exact1M := strings.Repeat("B", vfs.MaxSessionDiffBytes)
	yamlFixture := `
world:
  id: quota-test
  default_uid: 0
  default_gid: 0
files:
  - path: /tmp
    type: dir
    mode: "1777"
  - path: /base600k
    type: file
    mode: "0644"
    content: "` + big600K + `"
  - path: /base1m
    type: file
    mode: "0644"
    content: "` + exact1M + `"
`
	w, err := vfs.LoadWorldYAML([]byte(yamlFixture))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	ctx := context.Background()

	t.Run("exact boundary and +1 byte", func(t *testing.T) {
		s := vfs.NewSession(w)
		maxPayload := make([]byte, vfs.MaxSessionDiffBytes-64)
		writeNewFile(t, ctx, s, "/tmp/exact", maxPayload, 0644)

		// +1 byte via append must fail.
		f, err := s.Open(ctx, "/tmp/exact", os.O_WRONLY|os.O_APPEND, 0)
		if err != nil {
			t.Fatalf("Open append: %v", err)
		}
		if _, err := f.Write([]byte("x")); !errors.Is(err, vfs.ErrQuotaExceeded) {
			t.Fatalf("Write +1 byte = %v, want ErrQuotaExceeded", err)
		}
		_ = f.Close()

		// Creating another file or dir at boundary must fail.
		if _, err := s.Open(ctx, "/tmp/extra", os.O_CREATE|os.O_WRONLY, 0644); !errors.Is(err, vfs.ErrQuotaExceeded) {
			t.Fatalf("Open O_CREATE at boundary = %v, want ErrQuotaExceeded", err)
		}
		if err := s.Mkdir(ctx, "/tmp/d", 0755); !errors.Is(err, vfs.ErrQuotaExceeded) {
			t.Fatalf("Mkdir at boundary = %v, want ErrQuotaExceeded", err)
		}

		// O_TRUNC frees quota.
		ft, err := s.Open(ctx, "/tmp/exact", os.O_WRONLY|os.O_TRUNC, 0)
		if err != nil {
			t.Fatalf("Open O_TRUNC: %v", err)
		}
		_ = ft.Close()
		writeNewFile(t, ctx, s, "/tmp/second", make([]byte, vfs.MaxSessionDiffBytes-128), 0644)

		// Remove frees quota.
		if err := s.Remove(ctx, "/tmp/second"); err != nil {
			t.Fatalf("Remove: %v", err)
		}
		writeNewFile(t, ctx, s, "/tmp/third", make([]byte, vfs.MaxSessionDiffBytes-128), 0644)
	})

	t.Run("CoW-modifying base file counts full overlay copy", func(t *testing.T) {
		s := vfs.NewSession(w)
		// Modifying 1 byte of 600 KiB base file puts 64 + 600 KiB into overlay.
		f, err := s.Open(ctx, "/base600k", os.O_WRONLY, 0)
		if err != nil {
			t.Fatalf("Open /base600k: %v", err)
		}
		if _, err := f.Write([]byte("Z")); err != nil {
			t.Fatalf("Write /base600k: %v", err)
		}
		if err := f.Close(); err != nil {
			t.Fatalf("Close /base600k: %v", err)
		}
		// Only ~424 KiB remaining, so 500 KiB must fail.
		f2, err := s.Open(ctx, "/tmp/other", os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatalf("Open /tmp/other: %v", err)
		}
		if _, err := f2.Write(make([]byte, 500*1024)); !errors.Is(err, vfs.ErrQuotaExceeded) {
			t.Fatalf("Write 500K after 600K CoW = %v, want ErrQuotaExceeded", err)
		}
		_ = f2.Close()

		// Base file of size 1 MiB cannot be CoW-modified in-place because 64 + 1 MiB > 1 MiB.
		s2 := vfs.NewSession(w)
		f3, err := s2.Open(ctx, "/base1m", os.O_WRONLY, 0)
		if err != nil {
			t.Fatalf("Open /base1m: %v", err)
		}
		if _, err := f3.Write([]byte("Z")); !errors.Is(err, vfs.ErrQuotaExceeded) {
			t.Fatalf("CoW write /base1m = %v, want ErrQuotaExceeded", err)
		}
		_ = f3.Close()
	})

	t.Run("many small files count metadata overhead", func(t *testing.T) {
		s := vfs.NewSession(w)
		maxFiles := vfs.MaxSessionDiffBytes / 64 // 16384
		for i := 0; i < maxFiles; i++ {
			f, err := s.Open(ctx, "/tmp/f"+strconv.Itoa(i), os.O_CREATE|os.O_WRONLY, 0644)
			if err != nil {
				t.Fatalf("create small file %d: %v", i, err)
			}
			_ = f.Close()
		}
		if _, err := s.Open(ctx, "/tmp/overflow", os.O_CREATE|os.O_WRONLY, 0644); !errors.Is(err, vfs.ErrQuotaExceeded) {
			t.Fatalf("16385th file = %v, want ErrQuotaExceeded", err)
		}
	})

	t.Run("concurrent open writable handles share quota", func(t *testing.T) {
		s := vfs.NewSession(w)
		f1, err := s.Open(ctx, "/tmp/h1", os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatalf("Open h1: %v", err)
		}
		f2, err := s.Open(ctx, "/tmp/h2", os.O_CREATE|os.O_WRONLY, 0644)
		if err != nil {
			t.Fatalf("Open h2: %v", err)
		}
		if _, err := f1.Write(make([]byte, 600*1024)); err != nil {
			t.Fatalf("Write h1: %v", err)
		}
		if _, err := f2.Write(make([]byte, 600*1024)); !errors.Is(err, vfs.ErrQuotaExceeded) {
			t.Fatalf("Write h2 while h1 open = %v, want ErrQuotaExceeded", err)
		}
		_ = f1.Close()
		_ = f2.Close()
	})
}

func TestMkdirChmodChownRemoveAndSnapshot(t *testing.T) {
	w := loadAct1World(t)
	ctx := context.Background()

	t.Run("Mkdir, Chmod, Chown, Remove, Snapshot", func(t *testing.T) {
		s := vfs.NewSession(w) // UID 1000
		root := vfs.NewSession(w, vfs.WithActor(0, 0))

		// Mkdir.
		if err := s.Mkdir(ctx, "/home/investigator/notes", 0); err != nil {
			t.Fatalf("Mkdir: %v", err)
		}
		st, err := s.Stat(ctx, "/home/investigator/notes")
		if err != nil || st.Type != vfs.NodeDir || st.Mode != 0755 {
			t.Fatalf("Stat new dir = %+v err=%v", st, err)
		}
		if err := s.Mkdir(ctx, "/home/investigator/notes", 0755); !errors.Is(err, vfs.ErrExist) {
			t.Fatalf("Mkdir duplicate = %v, want ErrExist", err)
		}
		if err := s.Mkdir(ctx, "/home/investigator/README.txt/sub", 0755); !errors.Is(err, vfs.ErrNotDir) {
			t.Fatalf("Mkdir under file = %v, want ErrNotDir", err)
		}
		if err := s.Mkdir(ctx, "/etc/no_perm", 0755); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Mkdir under /etc as UID 1000 = %v, want ErrPermission", err)
		}

		// Chmod: owner UID 1000 unlocks relay_key.enc; non-owner fails.
		if err := s.Chmod(ctx, "/etc/passwd", 0666); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Chmod non-owner = %v, want ErrPermission", err)
		}
		if err := s.Chmod(ctx, "/opt/telemetry/vault/relay_key.enc", 0400); err != nil {
			t.Fatalf("Chmod owner: %v", err)
		}
		key := readAllFile(t, ctx, s, "/opt/telemetry/vault/relay_key.enc")
		if !strings.Contains(key, "RELAY_KEY=ECHO-DROWNED-7749-ABYSSAL") {
			t.Fatalf("unexpected relay_key.enc after chmod: %q", key)
		}

		// Chown: non-owner fails, owner changing UID fails, owner changing GID succeeds, root changes both.
		if err := s.Chown(ctx, "/etc/passwd", 1000, 1000); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Chown non-owner = %v, want ErrPermission", err)
		}
		if err := s.Chown(ctx, "/home/investigator/README.txt", 0, 1000); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Chown changing UID as non-root = %v, want ErrPermission", err)
		}
		if err := s.Chown(ctx, "/home/investigator/README.txt", 1000, 1001); err != nil {
			t.Fatalf("Chown GID as owner: %v", err)
		}
		if err := root.Chown(ctx, "/etc/passwd", 1000, 1000); err != nil {
			t.Fatalf("Chown as root: %v", err)
		}

		// Remove: root / -> ErrPermission; non-empty dir -> error; empty -> succeeds; tombstone + re-create.
		if err := root.Remove(ctx, "/"); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Remove / = %v, want ErrPermission", err)
		}
		if err := s.Remove(ctx, "/home/investigator"); err == nil {
			t.Fatalf("expected error removing non-empty dir")
		}
		if err := s.Remove(ctx, "/home/investigator/README.txt"); err != nil {
			t.Fatalf("Remove README.txt: %v", err)
		}
		if err := s.Remove(ctx, "/home/investigator/.bash_history"); err != nil {
			t.Fatalf("Remove .bash_history: %v", err)
		}
		if err := s.Remove(ctx, "/home/investigator/notes"); err != nil {
			t.Fatalf("Remove notes: %v", err)
		}
		if err := s.Remove(ctx, "/home/investigator"); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("UID 1000 Remove /home/investigator (/home is 0755 root) = %v, want ErrPermission", err)
		}
		// Separate root session still sees base files in /home/investigator until removed there.
		if err := root.Remove(ctx, "/home/investigator"); err == nil {
			t.Fatalf("expected error removing non-empty /home/investigator in root session")
		}
		if err := root.Remove(ctx, "/home/investigator/README.txt"); err != nil {
			t.Fatalf("root Remove README.txt: %v", err)
		}
		if err := root.Remove(ctx, "/home/investigator/.bash_history"); err != nil {
			t.Fatalf("root Remove .bash_history: %v", err)
		}
		if err := root.Remove(ctx, "/home/investigator"); err != nil {
			t.Fatalf("root Remove empty /home/investigator: %v", err)
		}
		if err := root.Mkdir(ctx, "/home/investigator", 0750); err != nil {
			t.Fatalf("re-create /home/investigator: %v", err)
		}
		entries, err := root.ReadDir(ctx, "/home/investigator")
		if err != nil {
			t.Fatalf("ReadDir re-created dir: %v", err)
		}
		if len(entries) != 0 {
			t.Fatalf("expected empty re-created dir, got %d entries", len(entries))
		}

		// Snapshot valid JSON.
		snap, err := s.Snapshot()
		if err != nil {
			t.Fatalf("Snapshot: %v", err)
		}
		var parsed struct {
			DiffBytes int                        `json:"diff_bytes"`
			Overlay   map[string]json.RawMessage `json:"overlay"`
			Deleted   []string                   `json:"deleted"`
			Processes map[string]json.RawMessage `json:"processes"`
		}
		if err := json.Unmarshal(snap, &parsed); err != nil {
			t.Fatalf("Snapshot invalid JSON: %v", err)
		}
		if parsed.DiffBytes <= 0 || len(parsed.Overlay) == 0 || len(parsed.Deleted) == 0 || len(parsed.Processes) != 5 {
			t.Fatalf("unexpected snapshot contents: diff=%d overlay=%d deleted=%d procs=%d",
				parsed.DiffBytes, len(parsed.Overlay), len(parsed.Deleted), len(parsed.Processes))
		}
	})
}

func TestProcDynamicAndKillHooks(t *testing.T) {
	w := loadAct1World(t)
	ctx := context.Background()

	boot := w.Meta().BootTime
	now := boot.Add(100 * time.Second)
	s := vfs.NewSession(w, vfs.WithClock(func() time.Time { return now }))

	// Dynamic /proc/uptime.
	up := readAllFile(t, ctx, s, "/proc/uptime")
	if up != "100.00 92.00\n" {
		t.Fatalf("/proc/uptime = %q, want %q", up, "100.00 92.00\n")
	}
	now = boot.Add(-10 * time.Second)
	upNeg := readAllFile(t, ctx, s, "/proc/uptime")
	if upNeg != "0.00 0.00\n" {
		t.Fatalf("negative uptime = %q, want 0.00 0.00\\n", upNeg)
	}

	// /proc/412 and /proc/412/cmdline before kill.
	if _, err := s.Stat(ctx, "/proc/412"); err != nil {
		t.Fatalf("Stat(/proc/412) before kill: %v", err)
	}
	cmdBefore := readAllFile(t, ctx, s, "/proc/412/cmdline")
	if !strings.Contains(cmdBefore, "/tmp/.cache/abyssal-exfil\x00--drain") {
		t.Fatalf("/proc/412/cmdline before kill = %q", cmdBefore)
	}

	// Signal 0 probe.
	if err := s.Kill(ctx, 412, 0); err != nil {
		t.Fatalf("Kill(412, 0): %v", err)
	}
	if err := s.Kill(ctx, 1, 0); err != nil {
		t.Fatalf("Kill(1, 0): %v", err)
	}
	if err := s.Kill(ctx, 99999, 0); !errors.Is(err, vfs.ErrNotExist) {
		t.Fatalf("Kill(99999, 0) = %v, want ErrNotExist", err)
	}

	// Protected PIDs.
	for _, pid := range []int{1, 118, 509} {
		if err := s.Kill(ctx, pid, 15); !errors.Is(err, vfs.ErrPermission) {
			t.Fatalf("Kill(%d, 15) = %v, want ErrPermission", pid, err)
		}
	}

	// Kill PID 412 with SIGTERM (15).
	if err := s.Kill(ctx, 412, 15); err != nil {
		t.Fatalf("Kill(412, 15): %v", err)
	}
	if err := s.Kill(ctx, 412, 15); !errors.Is(err, vfs.ErrNotExist) {
		t.Fatalf("second Kill(412, 15) = %v, want ErrNotExist", err)
	}

	// /proc/412/cmdline must now return ErrNotExist, and ReadDir(/proc/412) is empty.
	if _, err := s.Stat(ctx, "/proc/412/cmdline"); !errors.Is(err, vfs.ErrNotExist) {
		t.Fatalf("Stat(/proc/412/cmdline) after kill = %v, want ErrNotExist", err)
	}
	if _, err := s.Open(ctx, "/proc/412/cmdline", os.O_RDONLY, 0); !errors.Is(err, vfs.ErrNotExist) {
		t.Fatalf("Open(/proc/412/cmdline) after kill = %v, want ErrNotExist", err)
	}
	p412Entries, err := s.ReadDir(ctx, "/proc/412")
	if err != nil {
		t.Fatalf("ReadDir(/proc/412) after kill: %v", err)
	}
	if len(p412Entries) != 0 {
		t.Fatalf("expected /proc/412 empty after kill, got %d entries", len(p412Entries))
	}

	// stop_exfil hook created /var/log/relay_alert.log.
	alert := readAllFile(t, ctx, s, "/var/log/relay_alert.log")
	wantAlert := "[03:42:11] ALERT: abyssal-exfil (pid 412) terminated; exfiltration pipe severed.\n"
	if alert != wantAlert {
		t.Fatalf("/var/log/relay_alert.log = %q, want %q", alert, wantAlert)
	}
}

func TestConcurrentSessionsAndHandleSafety(t *testing.T) {
	w := loadAct1World(t)
	ctx := context.Background()

	const sessions = 12
	var wg sync.WaitGroup
	wg.Add(sessions)
	for g := 0; g < sessions; g++ {
		go func(id int) {
			defer wg.Done()
			s := vfs.NewSession(w)
			// Mutate files, directories, permissions, and processes independently.
			dir := "/tmp/worker"
			_ = s.Mkdir(ctx, dir, 0755)
			f, err := s.Open(ctx, dir+"/out.txt", os.O_CREATE|os.O_RDWR, 0644)
			if err != nil {
				t.Errorf("session %d Open: %v", id, err)
				return
			}
			// Concurrent Read/Write/Close on same handle to exercise vfsFile mutex.
			var hwg sync.WaitGroup
			for k := 0; k < 4; k++ {
				hwg.Add(1)
				go func() {
					defer hwg.Done()
					_, _ = f.Write([]byte("abc"))
					_, _ = f.Read(make([]byte, 2))
				}()
			}
			hwg.Wait()
			if err := f.Close(); err != nil {
				t.Errorf("session %d Close: %v", id, err)
			}
			if _, err := s.Stat(ctx, "/"); err != nil {
				t.Errorf("session %d Stat(/): %v", id, err)
			}
			if _, err := s.ReadDir(ctx, "/etc"); err != nil {
				t.Errorf("session %d ReadDir(/etc): %v", id, err)
			}
			if err := s.Chmod(ctx, "/opt/telemetry/vault/relay_key.enc", 0400); err != nil {
				t.Errorf("session %d Chmod: %v", id, err)
			}
			if err := s.Kill(ctx, 412, 15); err != nil {
				t.Errorf("session %d Kill(412): %v", id, err)
			}
			if _, err := s.Snapshot(); err != nil {
				t.Errorf("session %d Snapshot: %v", id, err)
			}
		}(g)
	}
	wg.Wait()

	// BaseWorld and a fresh session remain clean.
	fresh := vfs.NewSession(w)
	if _, err := fresh.Stat(ctx, "/tmp/worker"); !errors.Is(err, vfs.ErrNotExist) {
		t.Fatalf("leaked /tmp/worker into fresh session: %v", err)
	}
	if _, err := fresh.Stat(ctx, "/var/log/relay_alert.log"); !errors.Is(err, vfs.ErrNotExist) {
		t.Fatalf("leaked relay_alert.log into fresh session: %v", err)
	}
	if _, err := fresh.Stat(ctx, "/proc/412/cmdline"); err != nil {
		t.Fatalf("expected /proc/412/cmdline alive in fresh session: %v", err)
	}
}

func TestListSocketsAndProcessLifecycle(t *testing.T) {
	yamlFixture := `
world:
  id: socket-drill
  default_uid: 0
  default_gid: 0
processes:
  - pid: 118
    ppid: 1
    uid: 0
    user: root
    tty: "?"
    state: Ss
    command: "/usr/sbin/sshd -D"
    protected: true
  - pid: 247
    ppid: 1
    uid: 1001
    user: sonar_svc
    tty: "?"
    state: Sl
    command: "/opt/telemetry/sonar-daemon"
    protected: false
  - pid: 412
    ppid: 1
    uid: 1001
    user: sonar_svc
    tty: "?"
    state: R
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
    local_addr: "10.44.0.12:8443"
    remote_addr: "0.0.0.0:0"
    state: LISTEN
    pid: 247
    program: sonar-daemon
  - proto: tcp
    local_addr: "10.44.0.12:51944"
    remote_addr: "198.51.100.44:9001"
    state: ESTAB
    pid: 412
    program: abyssal-exfil
  - proto: tcp
    local_addr: "10.44.0.12:40112"
    remote_addr: "10.44.0.25:443"
    state: TIME-WAIT
    pid: 0
  - proto: udp
    local_addr: "127.0.0.1:5353"
    remote_addr: "0.0.0.0:0"
    state: UNCONN
    pid: 9999
    program: dead-mdns
`
	w, err := vfs.LoadWorldYAML([]byte(yamlFixture))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	ctx := context.Background()

	cases := []struct {
		name      string
		killPIDs  []int
		wantAddrs []string
	}{
		{
			name:      "initial sockets exclude non-existent PID 9999 and keep PID 0",
			killPIDs:  nil,
			wantAddrs: []string{"0.0.0.0:22", "10.44.0.12:8443", "10.44.0.12:51944", "10.44.0.12:40112"},
		},
		{
			name:      "killing rogue PID 412 removes its socket",
			killPIDs:  []int{412},
			wantAddrs: []string{"0.0.0.0:22", "10.44.0.12:8443", "10.44.0.12:40112"},
		},
		{
			name:      "killing both 247 and 412 leaves sshd and PID 0 sockets",
			killPIDs:  []int{247, 412},
			wantAddrs: []string{"0.0.0.0:22", "10.44.0.12:40112"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := vfs.NewSession(w)
			for _, pid := range tc.killPIDs {
				if err := s.Kill(ctx, pid, 15); err != nil {
					t.Fatalf("Kill(%d): %v", pid, err)
				}
			}
			socks, err := s.ListSockets(ctx)
			if err != nil {
				t.Fatalf("ListSockets: %v", err)
			}
			got := make([]string, 0, len(socks))
			for _, sk := range socks {
				got = append(got, sk.LocalAddr)
			}
			if strings.Join(got, ",") != strings.Join(tc.wantAddrs, ",") {
				t.Fatalf("ListSockets addrs = %v, want %v", got, tc.wantAddrs)
			}

			// Mutating returned slice must not affect subsequent ListSockets calls or sibling sessions.
			if len(socks) > 0 {
				socks[0].LocalAddr = "MUTATED"
				socks[0].Program = "MUTATED"
			}
			socksAgain, err := s.ListSockets(ctx)
			if err != nil {
				t.Fatalf("ListSockets second call: %v", err)
			}
			if len(socksAgain) > 0 && socksAgain[0].LocalAddr == "MUTATED" {
				t.Fatal("ListSockets exposed mutable internal slice")
			}
		})
	}

	t.Run("canceled context returns error", func(t *testing.T) {
		s := vfs.NewSession(w)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := s.ListSockets(cctx); !errors.Is(err, context.Canceled) {
			t.Fatalf("ListSockets(canceled) = %v, want context.Canceled", err)
		}
	})
}

func TestEvaluateReport(t *testing.T) {
	yamlFixture := `
world:
  id: drill-eval
  title: "Drill: Abyssal Exfil Containment"
  act: 1
  default_uid: 0
  default_gid: 0
  hints:
    - level: 1
      title: "Check network sockets"
      body: "Run ss -tunap"
  report_fields:
    - id: c2_ip
      label: "Attacker C2 Address"
    - id: malware_bin
      label: "Malware Binary"
    - id: token
      label: "Override Token"
  evaluation:
    iocs:
      - field_id: c2_ip
        label: "Attacker C2 Address"
        expected: ["198.51.100.44", "198.51.100.44:9001"]
      - field_id: malware_bin
        label: "Malware Binary"
        expected: ["abyssal-exfil"]
        match_mode: contains
      - field_id: token
        label: "Override Token"
        expected: ["ECH0-7749-DROWNED"]
        match_mode: case_insensitive
    required_killed_pids: [412]
    protected_pids: [1, 247]
    required_removed_paths:
      - /tmp/.cache/abyssal-exfil
      - /etc/cron.d/persist_link
processes:
  - pid: 1
    ppid: 0
    uid: 0
    user: root
    command: "/sbin/init"
    protected: true
  - pid: 247
    ppid: 1
    uid: 1001
    user: sonar_svc
    command: "/opt/telemetry/sonar-daemon"
    protected: false
  - pid: 412
    ppid: 1
    uid: 1001
    user: sonar_svc
    command: "/tmp/.cache/abyssal-exfil"
    protected: false
files:
  - path: /tmp/.cache/abyssal-exfil
    type: file
    mode: "0755"
    content: "payload"
  - path: /etc/cron.d
    type: dir
    mode: "0755"
  - path: /etc/cron.d/persist_link
    type: symlink
    target: /tmp/.cache/abyssal-exfil
`
	w, err := vfs.LoadWorldYAML([]byte(yamlFixture))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	ctx := context.Background()

	// Verify Meta() defensive copies for Hints, ReportFields, and Evaluation.
	metaMut := w.Meta()
	metaMut.Hints[0].Title = "CORRUPTED"
	metaMut.ReportFields[0].Label = "CORRUPTED"
	metaMut.Evaluation.IOCs[0].Expected[0] = "0.0.0.0"
	metaMut.Evaluation.RequiredKilledPIDs[0] = 999
	if w.Meta().Evaluation.IOCs[0].Expected[0] != "198.51.100.44" || w.Meta().Hints[0].Title == "CORRUPTED" {
		t.Fatal("BaseWorld.Meta() leaked mutable slice/pointer into immutable BaseWorld")
	}

	validAnswers := map[string]string{
		"c2_ip":       "  198.51.100.44:9001 ",
		"malware_bin": "/tmp/.cache/abyssal-exfil --drain",
		"token":       "  ech0-7749-drowned\n",
	}

	cases := []struct {
		name           string
		setup          func(t *testing.T, s *vfs.SessionFS)
		answers        map[string]string
		wantPassed     bool
		wantScore      int
		wantMaxScore   int
		wantCollateral int
		wantCheckFail  string
	}{
		{
			name: "full pass with exact, contains, case_insensitive trimmed IOCs and full containment",
			setup: func(t *testing.T, s *vfs.SessionFS) {
				if err := s.Kill(ctx, 412, 15); err != nil {
					t.Fatalf("Kill(412): %v", err)
				}
				if err := s.Remove(ctx, "/tmp/.cache/abyssal-exfil"); err != nil {
					t.Fatalf("Remove binary: %v", err)
				}
				if err := s.Remove(ctx, "/etc/cron.d/persist_link"); err != nil {
					t.Fatalf("Remove symlink: %v", err)
				}
			},
			answers:        validAnswers,
			wantPassed:     true,
			wantScore:      6,
			wantMaxScore:   6,
			wantCollateral: 0,
		},
		{
			name: "wrong IOC fails evaluation without leaking expected secret",
			setup: func(t *testing.T, s *vfs.SessionFS) {
				_ = s.Kill(ctx, 412, 15)
				_ = s.Remove(ctx, "/tmp/.cache/abyssal-exfil")
				_ = s.Remove(ctx, "/etc/cron.d/persist_link")
			},
			answers: map[string]string{
				"c2_ip":       "10.0.0.1",
				"malware_bin": "/tmp/.cache/abyssal-exfil",
				"token":       "",
			},
			wantPassed:     false,
			wantScore:      4,
			wantMaxScore:   6,
			wantCollateral: 0,
			wantCheckFail:  "c2_ip",
		},
		{
			name: "dangling symlink still fails Lstat removal check and live rogue PID fails kill check",
			setup: func(t *testing.T, s *vfs.SessionFS) {
				// Remove target binary only; leave symlink /etc/cron.d/persist_link dangling and PID 412 alive.
				if err := s.Remove(ctx, "/tmp/.cache/abyssal-exfil"); err != nil {
					t.Fatalf("Remove binary: %v", err)
				}
			},
			answers:        validAnswers,
			wantPassed:     false,
			wantScore:      4,
			wantMaxScore:   6,
			wantCollateral: 0,
			wantCheckFail:  "remove_path_/etc/cron.d/persist_link",
		},
		{
			name: "collateral damage on protected PID fails evaluation even with max positive score",
			setup: func(t *testing.T, s *vfs.SessionFS) {
				if err := s.Kill(ctx, 412, 15); err != nil {
					t.Fatalf("Kill(412): %v", err)
				}
				// Carelessly terminate critical service PID 247.
				if err := s.Kill(ctx, 247, 15); err != nil {
					t.Fatalf("Kill(247): %v", err)
				}
				_ = s.Remove(ctx, "/tmp/.cache/abyssal-exfil")
				_ = s.Remove(ctx, "/etc/cron.d/persist_link")
			},
			answers:        validAnswers,
			wantPassed:     false,
			wantScore:      6,
			wantMaxScore:   6,
			wantCollateral: 1,
			wantCheckFail:  "protected_pid_247",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := vfs.NewSession(w)
			if tc.setup != nil {
				tc.setup(t, s)
			}
			res, err := s.EvaluateReport(ctx, tc.answers)
			if err != nil {
				t.Fatalf("EvaluateReport: %v", err)
			}
			if res.Passed != tc.wantPassed {
				t.Fatalf("Passed = %v, want %v (summary=%q)", res.Passed, tc.wantPassed, res.Summary)
			}
			if res.Score != tc.wantScore || res.MaxScore != tc.wantMaxScore {
				t.Fatalf("Score = %d/%d, want %d/%d", res.Score, res.MaxScore, tc.wantScore, tc.wantMaxScore)
			}
			if len(res.CollateralDamage) != tc.wantCollateral {
				t.Fatalf("CollateralDamage = %v, want len %d", res.CollateralDamage, tc.wantCollateral)
			}
			if strings.TrimSpace(res.Summary) == "" {
				t.Fatal("expected non-empty human-readable Summary")
			}
			for _, ch := range res.Checks {
				if strings.Contains(ch.Detail, "ECH0-7749-DROWNED") || strings.Contains(ch.Detail, "198.51.100.44") {
					t.Fatalf("check detail leaked expected IOC secret: %+v", ch)
				}
			}
			if tc.wantCheckFail != "" {
				foundFailed := false
				for _, ch := range res.Checks {
					if ch.ID == tc.wantCheckFail && !ch.Passed {
						foundFailed = true
						break
					}
				}
				if !foundFailed {
					t.Fatalf("expected failed check %q in %+v", tc.wantCheckFail, res.Checks)
				}
			}
		})
	}

	t.Run("world without evaluation spec passes cleanly", func(t *testing.T) {
		noEvalWorld, err := vfs.LoadWorldYAML([]byte("world:\n  id: no-eval\n"))
		if err != nil {
			t.Fatalf("LoadWorldYAML: %v", err)
		}
		s := vfs.NewSession(noEvalWorld)
		res, err := s.EvaluateReport(ctx, nil)
		if err != nil {
			t.Fatalf("EvaluateReport: %v", err)
		}
		if !res.Passed || res.Score != 0 || res.MaxScore != 0 || len(res.CollateralDamage) != 0 {
			t.Fatalf("unexpected empty evaluation result: %+v", res)
		}
	})

	t.Run("canceled context returns error", func(t *testing.T) {
		s := vfs.NewSession(w)
		cctx, cancel := context.WithCancel(ctx)
		cancel()
		if _, err := s.EvaluateReport(cctx, validAnswers); !errors.Is(err, context.Canceled) {
			t.Fatalf("EvaluateReport(canceled) = %v, want context.Canceled", err)
		}
	})
}

func TestSupplementaryGroupPermissions(t *testing.T) {
	w, err := vfs.LoadWorldYAML([]byte(`
world:
  id: supp-groups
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
      Accepted password for telemetry_ops from 203.0.113.77
`))
	if err != nil {
		t.Fatalf("LoadWorldYAML: %v", err)
	}
	ctx := context.Background()

	// Actor uid=1000, gid=1000 is a supplementary member of adm (gid=4) -> read succeeds.
	analystSession := vfs.NewSession(w, vfs.WithActor(1000, 1000))
	got := readAllFile(t, ctx, analystSession, "/var/log/auth.log")
	if !strings.Contains(got, "203.0.113.77") {
		t.Fatalf("expected auth.log content, got %q", got)
	}

	// Actor uid=1005, gid=1005 is NOT a member of adm (gid=4) -> ErrPermission.
	outsiderSession := vfs.NewSession(w, vfs.WithActor(1005, 1005))
	if _, err := outsiderSession.Open(ctx, "/var/log/auth.log", os.O_RDONLY, 0); !errors.Is(err, vfs.ErrPermission) {
		t.Fatalf("outsider Open(/var/log/auth.log) = %v, want vfs.ErrPermission", err)
	}
}
