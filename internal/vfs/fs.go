package vfs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxSessionDiffBytes caps total Copy-on-Write diff bytes accumulated per session (1 MiB).
const MaxSessionDiffBytes = 1 << 20

const inodeMetaBytes = 64

// ProcessEntry represents a live virtual process inside a SessionFS.
type ProcessEntry struct {
	PID        int
	PPID       int
	UID        uint32
	User       string
	TTY        string
	State      string
	StartTime  time.Time
	Command    string
	Protected  bool
	HookOnKill string
}

// SessionOption customizes a new CoW SessionFS.
type SessionOption func(*SessionFS)

// WithActor sets the acting UID and GID for permission checks on the session.
func WithActor(uid, gid uint32) SessionOption {
	return func(s *SessionFS) {
		s.actorUID = uid
		s.actorGID = gid
	}
}

// WithClock overrides the clock used for timestamps and dynamic /proc/uptime.
func WithClock(now func() time.Time) SessionOption {
	return func(s *SessionFS) {
		if now != nil {
			s.now = now
		}
	}
}

type pendingHandle struct {
	path  string
	size  int
	dirty bool
}

// SessionFS is a concurrency-safe Copy-on-Write filesystem session backed by an immutable BaseWorld.
type SessionFS struct {
	mu          sync.RWMutex
	base        *BaseWorld
	overlay     map[string]*Inode
	deleted     map[string]bool
	openPending map[*vfsFile]pendingHandle
	processes   map[int]*ProcessEntry
	sockets     []SocketSpec
	nextID      uint64
	diffBytes   int
	actorUID    uint32
	actorGID    uint32
	now         func() time.Time
}

// NewSession creates an isolated CoW filesystem session over an immutable BaseWorld.
func NewSession(base *BaseWorld, opts ...SessionOption) *SessionFS {
	if base == nil {
		base, _ = BuildBaseWorld(&WorldManifest{})
	}
	var maxID uint64
	for _, n := range base.nodes {
		if n.ID > maxID {
			maxID = n.ID
		}
	}
	procs := make(map[int]*ProcessEntry, len(base.processes))
	for pid, p := range base.processes {
		procs[pid] = &ProcessEntry{
			PID:        p.PID,
			PPID:       p.PPID,
			UID:        p.UID,
			User:       p.User,
			TTY:        p.TTY,
			State:      p.State,
			StartTime:  p.StartTime,
			Command:    p.Command,
			Protected:  p.Protected,
			HookOnKill: p.HookOnKill,
		}
	}
	var socks []SocketSpec
	if len(base.sockets) > 0 {
		socks = make([]SocketSpec, len(base.sockets))
		copy(socks, base.sockets)
	}
	s := &SessionFS{
		base:        base,
		overlay:     make(map[string]*Inode),
		deleted:     make(map[string]bool),
		openPending: make(map[*vfsFile]pendingHandle),
		processes:   procs,
		sockets:     socks,
		nextID:      maxID + 1,
		actorUID:    base.meta.DefaultUID,
		actorGID:    base.meta.DefaultGID,
		now:         func() time.Time { return base.meta.BootTime.Add(62 * time.Minute) },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}
	return s
}

// Stat returns metadata for path, following symlinks within MaxSymlinkDepth.
func (s *SessionFS) Stat(ctx context.Context, p string) (*Inode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	resolved, n, err := s.resolveLocked(p, true)
	if err != nil {
		return nil, err
	}
	return s.materializeCopyLocked(resolved, n)
}

// Lstat returns metadata for path without following a trailing symlink.
func (s *SessionFS) Lstat(ctx context.Context, p string) (*Inode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	resolved, n, err := s.resolveLocked(p, false)
	if err != nil {
		return nil, err
	}
	return s.materializeCopyLocked(resolved, n)
}

// ReadDir returns sorted defensive copies of directory entries at path.
func (s *SessionFS) ReadDir(ctx context.Context, p string) ([]*Inode, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	resolved, dirNode, err := s.resolveLocked(p, true)
	if err != nil {
		return nil, err
	}
	if dirNode.Type != NodeDir {
		return nil, ErrNotDir
	}
	if !s.hasPermLocked(dirNode, 04) {
		return nil, ErrPermission
	}

	entriesMap := make(map[string]*Inode)
	prefix := resolved
	if prefix != "/" {
		prefix += "/"
	}

	addFrom := func(source map[string]*Inode) {
		for nodePath := range source {
			if nodePath == resolved || !strings.HasPrefix(nodePath, prefix) {
				continue
			}
			rest := strings.TrimPrefix(nodePath, prefix)
			if rest == "" || strings.Contains(rest, "/") {
				continue
			}
			live := s.rawNodeLocked(nodePath)
			if live == nil {
				continue
			}
			cp, err := s.materializeCopyLocked(nodePath, live)
			if err != nil {
				// Dynamic node may currently be inactive (e.g., /proc/<dead-pid>).
				continue
			}
			entriesMap[rest] = cp
		}
	}

	addFrom(s.base.nodes)
	addFrom(s.overlay)

	names := make([]string, 0, len(entriesMap))
	for name := range entriesMap {
		names = append(names, name)
	}
	sort.Strings(names)

	out := make([]*Inode, 0, len(names))
	for _, name := range names {
		out = append(out, entriesMap[name])
	}
	return out, nil
}

// Open opens a virtual file for reading and/or writing inside the CoW overlay.
func (s *SessionFS) Open(ctx context.Context, p string, flags int, perm fs.FileMode) (io.ReadWriteCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	accMode := flags & 0x3
	wantRead := accMode == os.O_RDONLY || accMode == os.O_RDWR
	wantWrite := accMode == os.O_WRONLY || accMode == os.O_RDWR || flags&os.O_TRUNC != 0 || flags&os.O_APPEND != 0

	s.mu.Lock()
	defer s.mu.Unlock()

	if flags&os.O_CREATE != 0 && flags&os.O_EXCL != 0 {
		if _, ln, lerr := s.resolveLocked(p, false); lerr == nil && ln != nil {
			return nil, ErrExist
		} else if lerr != nil && lerr != ErrNotExist {
			return nil, lerr
		}
	}

	resolved, n, err := s.resolveLocked(p, true)
	if err != nil {
		if err != ErrNotExist || flags&os.O_CREATE == 0 {
			return nil, err
		}
		targetPath, parentNode, perr := s.resolveCreateTargetLocked(p)
		if perr != nil {
			return nil, perr
		}
		if parentNode.Type != NodeDir {
			return nil, ErrNotDir
		}
		if !s.hasPermLocked(parentNode, 03) {
			return nil, ErrPermission
		}
		targetName := baseName(targetPath)
		if targetName == "/" || targetName == "" {
			return nil, ErrInvalid
		}
		resolved = targetPath
		if perm == 0 {
			perm = 0644
		}
		if s.projectedBytesLocked(resolved, 0, true, nil) > MaxSessionDiffBytes {
			return nil, ErrQuotaExceeded
		}
		n = &Inode{
			ID:      s.allocIDLocked(),
			Name:    targetName,
			Type:    NodeFile,
			Mode:    perm & 0777,
			UID:     s.actorUID,
			GID:     s.actorGID,
			ModTime: s.now(),
		}
		delete(s.deleted, resolved)
		s.setOverlayLocked(resolved, n)
	} else {
		if flags&os.O_CREATE != 0 && flags&os.O_EXCL != 0 {
			return nil, ErrExist
		}
		if n.Type == NodeDir {
			return nil, ErrIsDir
		}
		if wantRead && !s.hasPermLocked(n, 04) {
			return nil, ErrPermission
		}
		if wantWrite && !s.hasPermLocked(n, 02) {
			return nil, ErrPermission
		}
		if n.Type == NodeDynamic && wantWrite {
			return nil, ErrPermission
		}
	}

	content, err := s.nodeContentLocked(resolved, n)
	if err != nil {
		return nil, err
	}

	if !wantWrite {
		return &vfsFile{
			data:     content,
			readable: true,
		}, nil
	}

	if flags&os.O_TRUNC != 0 {
		if _, inOv := s.overlay[resolved]; !inOv {
			if s.projectedBytesLocked(resolved, 0, true, nil) > MaxSessionDiffBytes {
				return nil, ErrQuotaExceeded
			}
		}
		cowNode := cloneInode(n)
		cowNode.Content = nil
		cowNode.ModTime = s.now()
		delete(s.deleted, resolved)
		s.setOverlayLocked(resolved, cowNode)
		content = nil
	}

	initial := append([]byte(nil), content...)
	var f *vfsFile
	f = &vfsFile{
		data:     initial,
		readable: wantRead,
		writable: true,
		appendAt: flags&os.O_APPEND != 0,
		onWrite: func(pendingLen int) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			if s.projectedBytesLocked(resolved, pendingLen, true, f) > MaxSessionDiffBytes {
				return ErrQuotaExceeded
			}
			s.openPending[f] = pendingHandle{
				path:  resolved,
				size:  pendingLen,
				dirty: true,
			}
			return nil
		},
		onClose: func(finalData []byte, dirty bool) error {
			s.mu.Lock()
			defer s.mu.Unlock()
			delete(s.openPending, f)
			if !dirty {
				return nil
			}
			cur := s.rawNodeLocked(resolved)
			if cur == nil {
				return ErrNotExist
			}
			if s.projectedBytesLocked(resolved, len(finalData), true, nil) > MaxSessionDiffBytes {
				return ErrQuotaExceeded
			}
			cow := cloneInode(cur)
			cow.Content = append([]byte(nil), finalData...)
			cow.ModTime = s.now()
			delete(s.deleted, resolved)
			s.setOverlayLocked(resolved, cow)
			return nil
		},
	}
	s.openPending[f] = pendingHandle{
		path:  resolved,
		size:  len(initial),
		dirty: false,
	}
	return f, nil
}

// Mkdir creates a new directory in the session CoW overlay.
func (s *SessionFS) Mkdir(ctx context.Context, p string, perm fs.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, existing, err := s.resolveLocked(p, false); err == nil && existing != nil {
		return ErrExist
	} else if err != nil && err != ErrNotExist {
		return err
	}

	parentResolved, parentNode, err := s.resolveParentLocked(p)
	if err != nil {
		return err
	}
	if parentNode.Type != NodeDir {
		return ErrNotDir
	}
	if !s.hasPermLocked(parentNode, 03) {
		return ErrPermission
	}

	name := baseName(cleanVirtualPath(p))
	if name == "/" || name == "" {
		return ErrExist
	}
	targetPath := path.Join(parentResolved, name)
	if perm == 0 {
		perm = 0755
	}
	if s.projectedBytesLocked(targetPath, 0, true, nil) > MaxSessionDiffBytes {
		return ErrQuotaExceeded
	}
	delete(s.deleted, targetPath)
	s.setOverlayLocked(targetPath, &Inode{
		ID:       s.allocIDLocked(),
		Name:     name,
		Type:     NodeDir,
		Mode:     perm,
		UID:      s.actorUID,
		GID:      s.actorGID,
		ModTime:  s.now(),
		Children: make(map[string]*Inode),
	})
	return nil
}

// Chmod updates permission mode bits on a virtual inode inside the CoW overlay.
func (s *SessionFS) Chmod(ctx context.Context, p string, mode fs.FileMode) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, n, err := s.resolveLocked(p, true)
	if err != nil {
		return err
	}
	if s.actorUID != 0 && s.actorUID != n.UID {
		return ErrPermission
	}
	if _, inOv := s.overlay[resolved]; !inOv {
		if s.projectedBytesLocked(resolved, len(n.Content), true, nil) > MaxSessionDiffBytes {
			return ErrQuotaExceeded
		}
	}
	cow := cloneInode(n)
	cow.Mode = mode
	cow.ModTime = s.now()
	s.setOverlayLocked(resolved, cow)
	return nil
}

// Chown updates UID and GID on a virtual inode inside the CoW overlay.
func (s *SessionFS) Chown(ctx context.Context, p string, uid, gid uint32) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, n, err := s.resolveLocked(p, true)
	if err != nil {
		return err
	}
	if s.actorUID != 0 && (s.actorUID != n.UID || uid != n.UID) {
		return ErrPermission
	}
	if _, inOv := s.overlay[resolved]; !inOv {
		if s.projectedBytesLocked(resolved, len(n.Content), true, nil) > MaxSessionDiffBytes {
			return ErrQuotaExceeded
		}
	}
	cow := cloneInode(n)
	cow.UID = uid
	cow.GID = gid
	cow.ModTime = s.now()
	s.setOverlayLocked(resolved, cow)
	return nil
}

// Remove deletes a virtual file, symlink, or empty directory from the CoW session view.
func (s *SessionFS) Remove(ctx context.Context, p string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	resolved, n, err := s.resolveLocked(p, false)
	if err != nil {
		return err
	}
	if resolved == "/" {
		return ErrPermission
	}
	parentResolved, parentNode, err := s.resolveParentLocked(resolved)
	if err == nil && parentNode != nil && !s.hasPermLocked(parentNode, 03) {
		return ErrPermission
	}
	_ = parentResolved
	if n.Type == NodeDir && s.hasChildrenLocked(resolved) {
		return fmt.Errorf("%w: directory not empty", ErrInvalid)
	}
	s.deleteOverlayLocked(resolved)
	s.deleted[resolved] = true
	return nil
}

// Snapshot serializes the session's CoW diff state (overlay, tombstones, and processes) as JSON.
func (s *SessionFS) Snapshot() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	type snapshotPayload struct {
		DiffBytes int                   `json:"diff_bytes"`
		Overlay   map[string]*Inode     `json:"overlay"`
		Deleted   []string              `json:"deleted"`
		Processes map[int]*ProcessEntry `json:"processes"`
	}
	deleted := make([]string, 0, len(s.deleted))
	for p, ok := range s.deleted {
		if ok {
			deleted = append(deleted, p)
		}
	}
	sort.Strings(deleted)

	overlayCopy := make(map[string]*Inode, len(s.overlay))
	for k, v := range s.overlay {
		overlayCopy[k] = cloneInode(v)
	}
	procsCopy := make(map[int]*ProcessEntry, len(s.processes))
	for pid, pr := range s.processes {
		cp := *pr
		procsCopy[pid] = &cp
	}

	return json.Marshal(snapshotPayload{
		DiffBytes: s.diffBytes,
		Overlay:   overlayCopy,
		Deleted:   deleted,
		Processes: procsCopy,
	})
}

// ListProcesses returns a sorted snapshot of live processes in this session.
func (s *SessionFS) ListProcesses(ctx context.Context) ([]ProcessEntry, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ProcessEntry, 0, len(s.processes))
	for _, p := range s.processes {
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PID < out[j].PID })
	return out, nil
}

// ListSockets returns defensive copies of active virtual sockets in this session,
// filtering out sockets bound to a PID (> 0) that is no longer in the live process table.
func (s *SessionFS) ListSockets(ctx context.Context) ([]SocketSpec, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SocketSpec, 0, len(s.sockets))
	for _, sk := range s.sockets {
		if sk.PID > 0 {
			if _, alive := s.processes[sk.PID]; !alive {
				continue
			}
		}
		out = append(out, sk)
	}
	return out, nil
}

// EvaluateReport grades submitted incident report answers and live session containment state
// against the scenario's declarative EvaluationSpec.
func (s *SessionFS) EvaluateReport(ctx context.Context, answers map[string]string) (EvaluationResult, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return EvaluationResult{}, err
		}
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	evalSpec := s.base.meta.Evaluation
	checks := make([]EvaluationCheck, 0)
	collateral := make([]string, 0)

	if evalSpec == nil {
		return EvaluationResult{
			Passed:           true,
			Score:            0,
			MaxScore:         0,
			Checks:           checks,
			CollateralDamage: collateral,
			Summary:          "No evaluation criteria configured for this scenario.",
		}, nil
	}

	score := 0
	maxScore := 0

	for _, ioc := range evalSpec.IOCs {
		maxScore++
		var raw string
		if answers != nil {
			raw = answers[ioc.FieldID]
		}
		actual := strings.TrimSpace(raw)
		matched := matchIOC(actual, ioc.Expected, ioc.MatchMode)
		if matched {
			score++
		}
		label := ioc.Label
		if label == "" {
			label = ioc.FieldID
		}
		detail := "Submitted response did not match expected indicator."
		if matched {
			detail = "Indicator verified."
		} else if actual == "" {
			detail = "No response provided."
		}
		checks = append(checks, EvaluationCheck{
			ID:     ioc.FieldID,
			Label:  label,
			Passed: matched,
			Detail: detail,
		})
	}

	for _, pid := range evalSpec.RequiredKilledPIDs {
		maxScore++
		_, alive := s.processes[pid]
		passed := !alive
		if passed {
			score++
		}
		detail := fmt.Sprintf("Process PID %d is still running.", pid)
		if passed {
			detail = fmt.Sprintf("Process PID %d has been terminated.", pid)
		}
		checks = append(checks, EvaluationCheck{
			ID:     fmt.Sprintf("kill_pid_%d", pid),
			Label:  fmt.Sprintf("Terminate rogue process PID %d", pid),
			Passed: passed,
			Detail: detail,
		})
	}

	for _, pid := range evalSpec.ProtectedPIDs {
		if _, alive := s.processes[pid]; !alive {
			procDesc := fmt.Sprintf("PID %d", pid)
			if bp, ok := s.base.processes[pid]; ok && bp.Command != "" {
				procDesc = fmt.Sprintf("PID %d (%s)", pid, bp.Command)
			}
			msg := fmt.Sprintf("Protected process %s was terminated.", procDesc)
			collateral = append(collateral, msg)
			checks = append(checks, EvaluationCheck{
				ID:     fmt.Sprintf("protected_pid_%d", pid),
				Label:  fmt.Sprintf("Preserve protected process PID %d", pid),
				Passed: false,
				Detail: msg,
			})
		}
	}

	for _, reqPath := range evalSpec.RequiredRemovedPaths {
		maxScore++
		cleaned := cleanVirtualPath(reqPath)
		err := s.lstatExistsLocked(cleaned)
		passed := errors.Is(err, ErrNotExist)
		if passed {
			score++
		}
		detail := fmt.Sprintf("Artifact %s is still present.", cleaned)
		if passed {
			detail = fmt.Sprintf("Artifact %s has been removed.", cleaned)
		}
		checks = append(checks, EvaluationCheck{
			ID:     fmt.Sprintf("remove_path_%s", cleaned),
			Label:  fmt.Sprintf("Remove artifact %s", cleaned),
			Passed: passed,
			Detail: detail,
		})
	}

	passed := score == maxScore && len(collateral) == 0
	var summary string
	switch {
	case passed:
		summary = fmt.Sprintf("Incident containment and report verified (%d/%d checks passed).", score, maxScore)
	case len(collateral) > 0:
		summary = fmt.Sprintf("Evaluation failed (%d/%d checks passed; %d collateral damage warning(s)).", score, maxScore, len(collateral))
	default:
		summary = fmt.Sprintf("Evaluation incomplete (%d/%d checks passed).", score, maxScore)
	}

	return EvaluationResult{
		Passed:           passed,
		Score:            score,
		MaxScore:         maxScore,
		Checks:           checks,
		CollateralDamage: collateral,
		Summary:          summary,
	}, nil
}

func (s *SessionFS) lstatExistsLocked(p string) error {
	resolved, n, err := s.resolveLocked(p, false)
	if err != nil {
		return err
	}
	_, err = s.materializeCopyLocked(resolved, n)
	return err
}

func matchIOC(actual string, expected []string, matchMode string) bool {
	mode := strings.ToLower(strings.TrimSpace(matchMode))
	for _, candidate := range expected {
		exp := strings.TrimSpace(candidate)
		switch mode {
		case "contains":
			if exp == "" {
				if actual == "" {
					return true
				}
			} else if strings.Contains(actual, exp) {
				return true
			}
		case "case_insensitive":
			if strings.EqualFold(actual, exp) {
				return true
			}
		default: // "", "exact"
			if actual == exp {
				return true
			}
		}
	}
	return false
}

// Kill delivers a virtual signal to pid and triggers any configured hook_on_kill.
func (s *SessionFS) Kill(ctx context.Context, pid int, signal int) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	p, ok := s.processes[pid]
	if !ok {
		return ErrNotExist
	}
	if signal == 0 {
		return nil
	}
	if p.Protected {
		return ErrPermission
	}
	hookID := p.HookOnKill
	delete(s.processes, pid)
	if hookID != "" {
		s.triggerHookLocked(hookID)
	}
	return nil
}

func (s *SessionFS) triggerHookLocked(hookID string) {
	h, ok := s.base.hooks[hookID]
	if !ok {
		return
	}
	if h.UnlockPath != "" {
		p := cleanVirtualPath(h.UnlockPath)
		msg := h.Message
		if msg != "" && !strings.HasSuffix(msg, "\n") {
			msg += "\n"
		}
		delete(s.deleted, p)
		existing := s.rawNodeLocked(p)
		if existing != nil {
			cow := cloneInode(existing)
			cow.Content = append(cow.Content, []byte(msg)...)
			cow.ModTime = s.now()
			s.setOverlayLocked(p, cow)
		} else {
			mode := fs.FileMode(0644)
			if h.UnlockMode != "" {
				if parsed, err := parsePosixMode(h.UnlockMode, NodeFile); err == nil {
					mode = parsed
				}
			}
			s.setOverlayLocked(p, &Inode{
				ID:      s.allocIDLocked(),
				Name:    baseName(p),
				Type:    NodeFile,
				Mode:    mode,
				UID:     0,
				GID:     0,
				ModTime: s.now(),
				Content: []byte(msg),
			})
		}
	}
}

func (s *SessionFS) allocIDLocked() uint64 {
	id := s.nextID
	s.nextID++
	return id
}

func (s *SessionFS) setOverlayLocked(p string, n *Inode) {
	if old, ok := s.overlay[p]; ok {
		s.diffBytes -= inodeMetaBytes + len(old.Content)
	}
	s.overlay[p] = n
	s.diffBytes += inodeMetaBytes + len(n.Content)
}

func (s *SessionFS) deleteOverlayLocked(p string) {
	if old, ok := s.overlay[p]; ok {
		s.diffBytes -= inodeMetaBytes + len(old.Content)
		delete(s.overlay, p)
	}
}

func (s *SessionFS) projectedBytesLocked(extraPath string, extraLen int, hasExtra bool, exclude *vfsFile) int {
	total := s.diffBytes
	maxByPath := make(map[string]int, len(s.openPending)+1)
	for h, ph := range s.openPending {
		if h == exclude || !ph.dirty {
			continue
		}
		if cur, ok := maxByPath[ph.path]; !ok || ph.size > cur {
			maxByPath[ph.path] = ph.size
		}
	}
	if hasExtra {
		if cur, ok := maxByPath[extraPath]; !ok || extraLen > cur {
			maxByPath[extraPath] = extraLen
		}
	}
	for p, targetLen := range maxByPath {
		if ov, ok := s.overlay[p]; ok {
			if targetLen > len(ov.Content) {
				total += targetLen - len(ov.Content)
			}
		} else {
			total += inodeMetaBytes + targetLen
		}
	}
	return total
}

func (s *SessionFS) rawNodeLocked(cleanPath string) *Inode {
	if s.deleted[cleanPath] {
		return nil
	}
	if n, ok := s.overlay[cleanPath]; ok {
		return n
	}
	return s.base.nodes[cleanPath]
}

func (s *SessionFS) hasChildrenLocked(dirPath string) bool {
	prefix := dirPath
	if prefix != "/" {
		prefix += "/"
	}
	for p := range s.base.nodes {
		if p != dirPath && strings.HasPrefix(p, prefix) && s.rawNodeLocked(p) != nil {
			return true
		}
	}
	for p := range s.overlay {
		if p != dirPath && strings.HasPrefix(p, prefix) && s.rawNodeLocked(p) != nil {
			return true
		}
	}
	return false
}

func (s *SessionFS) resolveCreateTargetLocked(rawPath string) (string, *Inode, error) {
	current := cleanVirtualPath(rawPath)
	depth := 0

	for {
		if current == "/" {
			n := s.rawNodeLocked("/")
			if n == nil {
				return "", nil, ErrNotExist
			}
			return "", nil, ErrExist
		}

		parts := strings.Split(strings.TrimPrefix(current, "/"), "/")
		built := ""
		parent := s.rawNodeLocked("/")
		if parent == nil {
			return "", nil, ErrNotExist
		}
		restarted := false

		for i, seg := range parts {
			isLast := i == len(parts)-1
			built = built + "/" + seg
			n := s.rawNodeLocked(built)
			if n == nil {
				if !isLast {
					return "", nil, ErrNotExist
				}
				if parent.Type != NodeDir {
					return "", nil, ErrNotDir
				}
				return built, parent, nil
			}
			if n.Type == NodeSymlink {
				depth++
				if depth > MaxSymlinkDepth {
					return "", nil, ErrSymlinkLoop
				}
				target := n.Target
				var next string
				if strings.HasPrefix(target, "/") {
					next = target
				} else {
					next = path.Join(parentDir(built), target)
				}
				if !isLast {
					next = path.Join(next, strings.Join(parts[i+1:], "/"))
				}
				current = cleanVirtualPath(next)
				restarted = true
				break
			}
			if !isLast && n.Type != NodeDir {
				return "", nil, ErrNotDir
			}
			parent = n
		}

		if !restarted {
			return "", nil, ErrExist
		}
	}
}

func (s *SessionFS) resolveParentLocked(p string) (string, *Inode, error) {
	cleaned := cleanVirtualPath(p)
	if cleaned == "/" {
		n := s.rawNodeLocked("/")
		if n == nil {
			return "", nil, ErrNotExist
		}
		return "/", n, nil
	}
	return s.resolveLocked(parentDir(cleaned), true)
}

func (s *SessionFS) resolveLocked(rawPath string, followLast bool) (string, *Inode, error) {
	current := cleanVirtualPath(rawPath)
	depth := 0

	for {
		if current == "/" {
			n := s.rawNodeLocked("/")
			if n == nil {
				return "", nil, ErrNotExist
			}
			return "/", n, nil
		}

		parts := strings.Split(strings.TrimPrefix(current, "/"), "/")
		built := ""
		restarted := false

		for i, seg := range parts {
			isLast := i == len(parts)-1
			built = built + "/" + seg
			n := s.rawNodeLocked(built)
			if n == nil {
				return "", nil, ErrNotExist
			}
			if n.Type == NodeSymlink && (!isLast || followLast) {
				depth++
				if depth > MaxSymlinkDepth {
					return "", nil, ErrSymlinkLoop
				}
				target := n.Target
				var next string
				if strings.HasPrefix(target, "/") {
					next = target
				} else {
					next = path.Join(parentDir(built), target)
				}
				if !isLast {
					next = path.Join(next, strings.Join(parts[i+1:], "/"))
				}
				current = cleanVirtualPath(next)
				restarted = true
				break
			}
			if !isLast && n.Type != NodeDir {
				return "", nil, ErrNotDir
			}
		}

		if !restarted {
			n := s.rawNodeLocked(current)
			if n == nil {
				return "", nil, ErrNotExist
			}
			return current, n, nil
		}
	}
}

func (s *SessionFS) nodeContentLocked(resolvedPath string, n *Inode) ([]byte, error) {
	if n.Type != NodeDynamic {
		return append([]byte(nil), n.Content...), nil
	}
	return s.evalDynamicLocked(resolvedPath, n.HookID)
}

func (s *SessionFS) evalDynamicLocked(resolvedPath, hookID string) ([]byte, error) {
	switch hookID {
	case "proc_uptime":
		elapsed := s.now().Sub(s.base.meta.BootTime).Seconds()
		if elapsed < 0 {
			elapsed = 0
		}
		return []byte(fmt.Sprintf("%.2f %.2f\n", elapsed, elapsed*0.92)), nil
	case "proc_412_cmdline":
		p, ok := s.processes[412]
		if !ok {
			return nil, ErrNotExist
		}
		fields := strings.Fields(p.Command)
		return []byte(strings.Join(fields, "\x00") + "\n"), nil
	default:
		if strings.HasPrefix(hookID, "proc_") && strings.HasSuffix(hookID, "_cmdline") {
			rawPID := strings.TrimSuffix(strings.TrimPrefix(hookID, "proc_"), "_cmdline")
			if pid, err := strconv.Atoi(rawPID); err == nil {
				p, ok := s.processes[pid]
				if !ok {
					return nil, ErrNotExist
				}
				return []byte(strings.Join(strings.Fields(p.Command), "\x00") + "\n"), nil
			}
		}
		if h, ok := s.base.hooks[hookID]; ok && h.Message != "" {
			return []byte(h.Message + "\n"), nil
		}
		return nil, ErrNotExist
	}
}

func (s *SessionFS) materializeCopyLocked(resolved string, n *Inode) (*Inode, error) {
	cp := cloneInode(n)
	if cp.Type == NodeDynamic {
		content, err := s.evalDynamicLocked(resolved, cp.HookID)
		if err != nil {
			return nil, err
		}
		cp.Content = content
	}
	return cp, nil
}

func (s *SessionFS) hasPermLocked(n *Inode, want fs.FileMode) bool {
	if s.actorUID == 0 {
		return true
	}
	perm := n.Mode.Perm()
	if s.actorUID == n.UID {
		return ((perm >> 6) & want) == want
	}
	grpOK := ((perm >> 3) & want) == want
	othOK := (perm & want) == want
	if s.actorGID == n.GID {
		return grpOK
	}
	if grpOK == othOK {
		return othOK
	}
	if s.actorInGroupLocked(n.GID) {
		return grpOK
	}
	return othOK
}

func (s *SessionFS) actorInGroupLocked(gid uint32) bool {
	var uname string
	if pw := s.rawNodeLocked("/etc/passwd"); pw != nil && pw.Type == NodeFile {
		for _, line := range strings.Split(string(pw.Content), "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 4 || parts[0] == "" {
				continue
			}
			uid64, err := strconv.ParseUint(parts[2], 10, 32)
			if err == nil && uint32(uid64) == s.actorUID {
				uname = parts[0]
				break
			}
		}
	}
	if uname == "" && s.actorUID == s.base.meta.DefaultUID {
		uname = s.base.meta.DefaultUser
	}
	if uname == "" {
		return false
	}
	if gr := s.rawNodeLocked("/etc/group"); gr != nil && gr.Type == NodeFile {
		for _, line := range strings.Split(string(gr.Content), "\n") {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 4 {
				continue
			}
			gid64, err := strconv.ParseUint(parts[2], 10, 32)
			if err != nil || uint32(gid64) != gid {
				continue
			}
			for _, member := range strings.Split(strings.TrimSpace(parts[3]), ",") {
				if strings.TrimSpace(member) == uname {
					return true
				}
			}
		}
	}
	return false
}

func cloneInode(n *Inode) *Inode {
	if n == nil {
		return nil
	}
	cp := *n
	cp.Content = append([]byte(nil), n.Content...)
	if n.Children != nil {
		cp.Children = make(map[string]*Inode, len(n.Children))
		for k, v := range n.Children {
			if v == nil {
				cp.Children[k] = nil
				continue
			}
			childCp := *v
			childCp.Content = append([]byte(nil), v.Content...)
			childCp.Children = nil
			cp.Children[k] = &childCp
		}
	}
	return &cp
}

type vfsFile struct {
	mu       sync.Mutex
	data     []byte
	pos      int
	readable bool
	writable bool
	appendAt bool
	dirty    bool
	closed   bool
	onWrite  func(pendingLen int) error
	onClose  func(finalData []byte, dirty bool) error
}

func (f *vfsFile) Read(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, ErrInvalid
	}
	if !f.readable {
		return 0, ErrPermission
	}
	if f.pos >= len(f.data) {
		return 0, io.EOF
	}
	n := copy(p, f.data[f.pos:])
	f.pos += n
	return n, nil
}

func (f *vfsFile) Write(p []byte) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, ErrInvalid
	}
	if !f.writable {
		return 0, ErrPermission
	}
	if len(p) == 0 {
		return 0, nil
	}
	writePos := f.pos
	if f.appendAt {
		writePos = len(f.data)
	}
	endPos := writePos + len(p)
	newLen := len(f.data)
	if endPos > newLen {
		newLen = endPos
	}
	if f.onWrite != nil {
		if err := f.onWrite(newLen); err != nil {
			return 0, err
		}
	}
	if newLen > len(f.data) {
		grown := make([]byte, newLen)
		copy(grown, f.data)
		f.data = grown
	}
	copy(f.data[writePos:], p)
	f.pos = endPos
	f.dirty = true
	return len(p), nil
}

func (f *vfsFile) Close() error {
	f.mu.Lock()
	if f.closed {
		f.mu.Unlock()
		return nil
	}
	f.closed = true
	dataCopy := append([]byte(nil), f.data...)
	dirty := f.dirty
	writable := f.writable
	onClose := f.onClose
	f.mu.Unlock()
	if writable && onClose != nil {
		return onClose(dataCopy, dirty)
	}
	return nil
}
