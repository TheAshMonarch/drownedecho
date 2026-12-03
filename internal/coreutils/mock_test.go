package coreutils

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"path"
	"strings"
	"sync"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

type mockVFS struct {
	mu     sync.RWMutex
	root   *vfs.Inode
	nextID uint64
	uid    uint32
	gid    uint32
	hooks  map[string]func() []byte
	now    time.Time
}

func newMockVFS(uid, gid uint32) *mockVFS {
	now := time.Date(2026, 11, 15, 14, 30, 0, 0, time.UTC)
	return &mockVFS{
		root: &vfs.Inode{
			ID:       1,
			Name:     "/",
			Type:     vfs.NodeDir,
			Mode:     fs.ModeDir | 0755,
			UID:      0,
			GID:      0,
			ModTime:  now,
			Children: make(map[string]*vfs.Inode),
		},
		nextID: 2,
		uid:    uid,
		gid:    gid,
		hooks:  make(map[string]func() []byte),
		now:    now,
	}
}

func (m *mockVFS) addDir(p string, mode fs.FileMode, uid, gid uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ensureDirLocked(path.Clean(p), mode, uid, gid)
}

func (m *mockVFS) ensureDirLocked(p string, mode fs.FileMode, uid, gid uint32) *vfs.Inode {
	if p == "/" || p == "." {
		return m.root
	}
	parts := strings.Split(strings.TrimPrefix(p, "/"), "/")
	cur := m.root
	for i, part := range parts {
		if part == "" {
			continue
		}
		child, ok := cur.Children[part]
		if !ok {
			dMode := fs.ModeDir | 0755
			dUID, dGID := uint32(0), uint32(0)
			if i == len(parts)-1 {
				dMode = fs.ModeDir | (mode & fs.ModePerm)
				dUID, dGID = uid, gid
			}
			child = &vfs.Inode{
				ID:       m.nextID,
				Name:     part,
				Type:     vfs.NodeDir,
				Mode:     dMode,
				UID:      dUID,
				GID:      dGID,
				ModTime:  m.now,
				Children: make(map[string]*vfs.Inode),
			}
			m.nextID++
			cur.Children[part] = child
		}
		cur = child
	}
	return cur
}

func (m *mockVFS) addFile(p string, content []byte, mode fs.FileMode, uid, gid uint32) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean(p)
	parent := m.ensureDirLocked(path.Dir(clean), 0755, 0, 0)
	cp := make([]byte, len(content))
	copy(cp, content)
	parent.Children[path.Base(clean)] = &vfs.Inode{
		ID:      m.nextID,
		Name:    path.Base(clean),
		Type:    vfs.NodeFile,
		Mode:    mode,
		UID:     uid,
		GID:     gid,
		ModTime: m.now,
		Content: cp,
	}
	m.nextID++
}

func (m *mockVFS) addDynamic(p string, hookID string, fn func() []byte, mode fs.FileMode) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean(p)
	parent := m.ensureDirLocked(path.Dir(clean), 0755, 0, 0)
	m.hooks[hookID] = fn
	parent.Children[path.Base(clean)] = &vfs.Inode{
		ID:      m.nextID,
		Name:    path.Base(clean),
		Type:    vfs.NodeDynamic,
		Mode:    mode,
		UID:     0,
		GID:     0,
		ModTime: m.now,
		HookID:  hookID,
	}
	m.nextID++
}

func (m *mockVFS) addSymlink(p, target string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean(p)
	parent := m.ensureDirLocked(path.Dir(clean), 0755, 0, 0)
	parent.Children[path.Base(clean)] = &vfs.Inode{
		ID:      m.nextID,
		Name:    path.Base(clean),
		Type:    vfs.NodeSymlink,
		Mode:    fs.ModeSymlink | 0777,
		UID:     0,
		GID:     0,
		ModTime: m.now,
		Target:  target,
	}
	m.nextID++
}

func cloneInode(n *vfs.Inode) *vfs.Inode {
	cp := *n
	if n.Content != nil {
		cp.Content = make([]byte, len(n.Content))
		copy(cp.Content, n.Content)
	}
	cp.Children = nil
	return &cp
}

func (m *mockVFS) checkAccess(n *vfs.Inode, want fs.FileMode) bool {
	if m.uid == 0 {
		return true
	}
	perm := n.Mode.Perm()
	var shift uint
	switch {
	case m.uid == n.UID:
		shift = 6
	case m.gid == n.GID:
		shift = 3
	default:
		shift = 0
	}
	return ((perm >> shift) & want) == want
}

func (m *mockVFS) resolveLocked(p string, followLast bool) (*vfs.Inode, error) {
	clean := path.Clean(p)
	if !strings.HasPrefix(clean, "/") {
		return nil, vfs.ErrInvalid
	}
	if clean == "/" {
		return m.root, nil
	}

	curPath := clean
	symlinksFollowed := 0
	for {
		parts := strings.Split(strings.TrimPrefix(curPath, "/"), "/")
		cur := m.root
		restarted := false
		for i, part := range parts {
			if part == "" {
				continue
			}
			if cur.Type != vfs.NodeDir {
				return nil, vfs.ErrNotDir
			}
			if !m.checkAccess(cur, 1) {
				return nil, vfs.ErrPermission
			}
			next, ok := cur.Children[part]
			if !ok {
				return nil, vfs.ErrNotExist
			}
			isLast := i == len(parts)-1
			if next.Type == vfs.NodeSymlink && (!isLast || followLast) {
				symlinksFollowed++
				if symlinksFollowed > vfs.MaxSymlinkDepth {
					return nil, vfs.ErrSymlinkLoop
				}
				var newBase string
				if strings.HasPrefix(next.Target, "/") {
					newBase = next.Target
				} else {
					parentDir := "/" + strings.Join(parts[:i], "/")
					newBase = path.Join(parentDir, next.Target)
				}
				if !isLast {
					newBase = path.Join(newBase, strings.Join(parts[i+1:], "/"))
				}
				curPath = path.Clean(newBase)
				if curPath == "/" {
					return m.root, nil
				}
				restarted = true
				break
			}
			cur = next
		}
		if !restarted {
			return cur, nil
		}
	}
}

func (m *mockVFS) Stat(ctx context.Context, p string) (*vfs.Inode, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, err := m.resolveLocked(p, true)
	if err != nil {
		return nil, err
	}
	cp := cloneInode(n)
	if cp.Type == vfs.NodeDynamic {
		if fn, ok := m.hooks[cp.HookID]; ok {
			cp.Content = fn()
		}
	}
	return cp, nil
}

func (m *mockVFS) Lstat(ctx context.Context, p string) (*vfs.Inode, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, err := m.resolveLocked(p, false)
	if err != nil {
		return nil, err
	}
	return cloneInode(n), nil
}

func (m *mockVFS) ReadDir(ctx context.Context, p string) ([]*vfs.Inode, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, err := m.resolveLocked(p, true)
	if err != nil {
		return nil, err
	}
	if n.Type != vfs.NodeDir {
		return nil, vfs.ErrNotDir
	}
	if !m.checkAccess(n, 4) {
		return nil, vfs.ErrPermission
	}
	out := make([]*vfs.Inode, 0, len(n.Children))
	for _, c := range n.Children {
		out = append(out, cloneInode(c))
	}
	return out, nil
}

type mockFile struct {
	*bytes.Reader
}

func (mockFile) Write(p []byte) (int, error) { return 0, vfs.ErrReadOnly }
func (mockFile) Close() error                { return nil }

func (m *mockVFS) Open(ctx context.Context, p string, _ int, _ fs.FileMode) (io.ReadWriteCloser, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	n, err := m.resolveLocked(p, true)
	if err != nil {
		return nil, err
	}
	if n.Type == vfs.NodeDir {
		return nil, vfs.ErrIsDir
	}
	if !m.checkAccess(n, 4) {
		return nil, vfs.ErrPermission
	}
	data := n.Content
	if n.Type == vfs.NodeDynamic {
		if fn, ok := m.hooks[n.HookID]; ok {
			data = fn()
		}
	}
	cp := make([]byte, len(data))
	copy(cp, data)
	return mockFile{bytes.NewReader(cp)}, nil
}

func (m *mockVFS) Mkdir(_ context.Context, p string, perm fs.FileMode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean(p)
	parent, err := m.resolveLocked(path.Dir(clean), true)
	if err != nil {
		return err
	}
	if parent.Type != vfs.NodeDir {
		return vfs.ErrNotDir
	}
	base := path.Base(clean)
	if _, exists := parent.Children[base]; exists {
		return vfs.ErrExist
	}
	parent.Children[base] = &vfs.Inode{
		ID:       m.nextID,
		Name:     base,
		Type:     vfs.NodeDir,
		Mode:     fs.ModeDir | (perm & fs.ModePerm),
		UID:      m.uid,
		GID:      m.gid,
		ModTime:  m.now,
		Children: make(map[string]*vfs.Inode),
	}
	m.nextID++
	return nil
}

func (m *mockVFS) Chmod(ctx context.Context, p string, mode fs.FileMode) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	n, err := m.resolveLocked(p, true)
	if err != nil {
		return err
	}
	if m.uid != 0 && m.uid != n.UID {
		return vfs.ErrPermission
	}
	typeBits := n.Mode &^ (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	permBits := mode & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	n.Mode = typeBits | permBits
	return nil
}

func (m *mockVFS) Chown(_ context.Context, p string, uid, gid uint32) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n, err := m.resolveLocked(p, true)
	if err != nil {
		return err
	}
	if m.uid != 0 {
		return vfs.ErrPermission
	}
	n.UID = uid
	n.GID = gid
	return nil
}

func (m *mockVFS) Remove(_ context.Context, p string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	clean := path.Clean(p)
	if clean == "/" {
		return vfs.ErrInvalid
	}
	parent, err := m.resolveLocked(path.Dir(clean), true)
	if err != nil {
		return err
	}
	base := path.Base(clean)
	if _, ok := parent.Children[base]; !ok {
		return vfs.ErrNotExist
	}
	delete(parent.Children, base)
	return nil
}

func (m *mockVFS) Snapshot() ([]byte, error) {
	return nil, errors.New("not implemented")
}

type killRecord struct {
	PID    int
	Signal int
}

type mockProcessManager struct {
	mu     sync.Mutex
	procs  []Process
	killed []killRecord
	uid    uint32
}

func (pm *mockProcessManager) List(ctx context.Context) ([]Process, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	pm.mu.Lock()
	defer pm.mu.Unlock()
	out := make([]Process, len(pm.procs))
	copy(out, pm.procs)
	return out, nil
}

func (pm *mockProcessManager) Kill(ctx context.Context, pid int, signal int) error {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return err
		}
	}
	pm.mu.Lock()
	defer pm.mu.Unlock()
	for i, p := range pm.procs {
		if p.PID == pid {
			if pm.uid != 0 && p.UID != pm.uid {
				return vfs.ErrPermission
			}
			pm.killed = append(pm.killed, killRecord{PID: pid, Signal: signal})
			if signal == 9 || signal == 15 {
				pm.procs = append(pm.procs[:i], pm.procs[i+1:]...)
			}
			return nil
		}
	}
	return vfs.ErrNotExist
}

func newTestExecContext(fsys vfs.FileSystem, stdin string) (*ExecContext, *bytes.Buffer, *bytes.Buffer) {
	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	env := map[string]string{
		"HOME": "/home/forensics",
		"USER": "forensics",
		"PATH": "/bin:/usr/bin",
	}
	ec := &ExecContext{
		FS:       fsys,
		Stdin:    strings.NewReader(stdin),
		Stdout:   stdout,
		Stderr:   stderr,
		Cwd:      "/",
		Env:      env,
		UID:      0,
		GID:      0,
		User:     "root",
		Hostname: "drowned-node",
		Now:      func() time.Time { return time.Date(2026, 11, 15, 14, 30, 0, 0, time.FixedZone("EST", -5*3600)) },
	}
	ec.SetCwd = func(dir string) { ec.Cwd = dir }
	ec.SetEnv = func(k, v string) { ec.Env[k] = v }
	ec.UnsetEnv = func(k string) { delete(ec.Env, k) }
	return ec, stdout, stderr
}

func runBuiltin(ec *ExecContext, name string, args ...string) (stdout, stderr string, code int, ok bool) {
	return runBuiltinCtx(context.Background(), ec, name, args...)
}

func runBuiltinCtx(ctx context.Context, ec *ExecContext, name string, args ...string) (stdout, stderr string, code int, ok bool) {
	outBuf := ec.Stdout.(*bytes.Buffer)
	errBuf := ec.Stderr.(*bytes.Buffer)
	outBuf.Reset()
	errBuf.Reset()
	code, ok = DispatchBuiltin(ctx, ec, name, args)
	return outBuf.String(), errBuf.String(), code, ok
}
