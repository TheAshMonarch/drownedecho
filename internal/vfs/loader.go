package vfs

import (
	"encoding/base64"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// BaseWorld holds the immutable base filesystem, metadata, hooks, sockets, and initial processes
// parsed from a declarative YAML world manifest.
type BaseWorld struct {
	meta      WorldMeta
	nodes     map[string]*Inode
	hooks     map[string]HookSpec
	processes map[int]ProcessSpec
	sockets   []SocketSpec
}

// Meta returns a defensive copy of the world's metadata and default environment.
func (w *BaseWorld) Meta() WorldMeta {
	return cloneWorldMeta(w.meta)
}

func cloneWorldMeta(src WorldMeta) WorldMeta {
	m := src
	if src.Env != nil {
		m.Env = make(map[string]string, len(src.Env))
		for k, v := range src.Env {
			m.Env[k] = v
		}
	}
	if src.Hints != nil {
		m.Hints = make([]HintSpec, len(src.Hints))
		copy(m.Hints, src.Hints)
	}
	if src.ReportFields != nil {
		m.ReportFields = make([]ReportFieldSpec, len(src.ReportFields))
		copy(m.ReportFields, src.ReportFields)
	}
	if src.Evaluation != nil {
		ev := *src.Evaluation
		if src.Evaluation.IOCs != nil {
			ev.IOCs = make([]IOCCheckSpec, len(src.Evaluation.IOCs))
			for i, ioc := range src.Evaluation.IOCs {
				iocCopy := ioc
				if ioc.Expected != nil {
					iocCopy.Expected = make([]string, len(ioc.Expected))
					copy(iocCopy.Expected, ioc.Expected)
				}
				ev.IOCs[i] = iocCopy
			}
		}
		if src.Evaluation.RequiredKilledPIDs != nil {
			ev.RequiredKilledPIDs = make([]int, len(src.Evaluation.RequiredKilledPIDs))
			copy(ev.RequiredKilledPIDs, src.Evaluation.RequiredKilledPIDs)
		}
		if src.Evaluation.ProtectedPIDs != nil {
			ev.ProtectedPIDs = make([]int, len(src.Evaluation.ProtectedPIDs))
			copy(ev.ProtectedPIDs, src.Evaluation.ProtectedPIDs)
		}
		if src.Evaluation.RequiredRemovedPaths != nil {
			ev.RequiredRemovedPaths = make([]string, len(src.Evaluation.RequiredRemovedPaths))
			copy(ev.RequiredRemovedPaths, src.Evaluation.RequiredRemovedPaths)
		}
		m.Evaluation = &ev
	}
	return m
}

// DecodeWorldYAML reads YAML bytes from r and constructs an immutable BaseWorld.
func DecodeWorldYAML(r io.Reader) (*BaseWorld, error) {
	if r == nil {
		return nil, fmt.Errorf("%w: nil reader", ErrInvalid)
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return LoadWorldYAML(data)
}

// LoadWorldYAML parses raw YAML manifest bytes into an immutable BaseWorld.
func LoadWorldYAML(data []byte) (*BaseWorld, error) {
	var m WorldManifest
	if err := yaml.Unmarshal(data, &m); err != nil {
		return nil, err
	}
	return BuildBaseWorld(&m)
}

// BuildBaseWorld validates a WorldManifest and constructs an immutable BaseWorld.
func BuildBaseWorld(m *WorldManifest) (*BaseWorld, error) {
	if m == nil {
		return nil, fmt.Errorf("%w: nil manifest", ErrInvalid)
	}
	meta := cloneWorldMeta(m.World)
	if meta.Hostname == "" {
		meta.Hostname = "localhost"
	}
	if meta.DefaultUser == "" {
		meta.DefaultUser = "root"
	}
	if meta.HomeDir == "" {
		meta.HomeDir = "/"
	}
	if meta.BootTime.IsZero() {
		meta.BootTime = time.Unix(0, 0).UTC()
	}

	var sockets []SocketSpec
	if len(m.Sockets) > 0 {
		sockets = make([]SocketSpec, len(m.Sockets))
		copy(sockets, m.Sockets)
	}

	w := &BaseWorld{
		meta:      meta,
		nodes:     make(map[string]*Inode, len(m.Files)+1),
		hooks:     make(map[string]HookSpec, len(m.Hooks)),
		processes: make(map[int]ProcessSpec, len(m.Processes)),
		sockets:   sockets,
	}

	for _, h := range m.Hooks {
		if h.ID == "" {
			return nil, fmt.Errorf("%w: hook missing id", ErrInvalid)
		}
		w.hooks[h.ID] = h
	}
	for _, p := range m.Processes {
		if p.PID <= 0 {
			return nil, fmt.Errorf("%w: invalid pid %d", ErrInvalid, p.PID)
		}
		w.processes[p.PID] = p
	}

	var nextID uint64 = 1
	allocID := func() uint64 {
		id := nextID
		nextID++
		return id
	}

	var ensureDir func(dirPath string, modTime time.Time) error
	ensureDir = func(dirPath string, modTime time.Time) error {
		dirPath = cleanVirtualPath(dirPath)
		if existing, ok := w.nodes[dirPath]; ok {
			if existing.Type != NodeDir {
				return fmt.Errorf("%w: %s", ErrNotDir, dirPath)
			}
			return nil
		}
		if dirPath != "/" {
			if err := ensureDir(parentDir(dirPath), modTime); err != nil {
				return err
			}
		}
		w.nodes[dirPath] = &Inode{
			ID:       allocID(),
			Name:     baseName(dirPath),
			Type:     NodeDir,
			Mode:     0755,
			ModTime:  modTime,
			Children: make(map[string]*Inode),
		}
		return nil
	}

	for _, spec := range m.Files {
		p := cleanVirtualPath(spec.Path)
		nodeType, err := parseNodeType(spec.Type)
		if err != nil {
			return nil, fmt.Errorf("path %q: %w", spec.Path, err)
		}
		mode, err := parsePosixMode(spec.Mode, nodeType)
		if err != nil {
			return nil, fmt.Errorf("path %q mode %q: %w", spec.Path, spec.Mode, err)
		}
		var content []byte
		if spec.ContentBase64 != "" {
			content, err = base64.StdEncoding.DecodeString(strings.TrimSpace(spec.ContentBase64))
			if err != nil {
				return nil, fmt.Errorf("path %q content_base64: %w", spec.Path, err)
			}
		} else if spec.Content != "" {
			content = []byte(spec.Content)
		}

		if p != "/" {
			if err := ensureDir(parentDir(p), meta.BootTime); err != nil {
				return nil, err
			}
		}

		mtime := spec.ModTime
		if mtime.IsZero() {
			mtime = meta.BootTime
		}

		var children map[string]*Inode
		if existing, ok := w.nodes[p]; ok && existing.Type == NodeDir {
			if nodeType != NodeDir {
				return nil, fmt.Errorf("%w: %s", ErrIsDir, p)
			}
			children = existing.Children
		} else if nodeType == NodeDir {
			children = make(map[string]*Inode)
		}

		w.nodes[p] = &Inode{
			ID:       allocID(),
			Name:     baseName(p),
			Type:     nodeType,
			Mode:     mode,
			UID:      spec.UID,
			GID:      spec.GID,
			ModTime:  mtime,
			Content:  content,
			Target:   spec.Target,
			Children: children,
			HookID:   spec.HookID,
		}
	}

	if _, ok := w.nodes["/"]; !ok {
		w.nodes["/"] = &Inode{
			ID:       allocID(),
			Name:     "/",
			Type:     NodeDir,
			Mode:     0755,
			ModTime:  meta.BootTime,
			Children: make(map[string]*Inode),
		}
	}

	for p, node := range w.nodes {
		if p == "/" {
			continue
		}
		par := w.nodes[parentDir(p)]
		if par != nil && par.Type == NodeDir {
			par.Children[node.Name] = node
		}
	}

	return w, nil
}

func parseNodeType(raw string) (NodeType, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "file", "":
		return NodeFile, nil
	case "dir":
		return NodeDir, nil
	case "symlink":
		return NodeSymlink, nil
	case "dynamic":
		return NodeDynamic, nil
	default:
		return NodeFile, fmt.Errorf("%w: unknown node type %q", ErrInvalid, raw)
	}
}

func parsePosixMode(raw string, t NodeType) (fs.FileMode, error) {
	if strings.TrimSpace(raw) == "" {
		switch t {
		case NodeDir:
			return 0755, nil
		case NodeSymlink:
			return 0777, nil
		default:
			return 0644, nil
		}
	}
	v, err := strconv.ParseUint(strings.TrimSpace(raw), 8, 32)
	if err != nil {
		return 0, err
	}
	mode := fs.FileMode(v & 0777)
	if v&04000 != 0 {
		mode |= fs.ModeSetuid
	}
	if v&02000 != 0 {
		mode |= fs.ModeSetgid
	}
	if v&01000 != 0 {
		mode |= fs.ModeSticky
	}
	return mode, nil
}

func cleanVirtualPath(p string) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	cleaned := path.Clean(p)
	if cleaned == "/.." || strings.HasPrefix(cleaned, "/../") || cleaned == "." {
		return "/"
	}
	return cleaned
}

func parentDir(p string) string {
	if p == "/" || p == "" {
		return "/"
	}
	d := path.Dir(p)
	if d == "." {
		return "/"
	}
	return d
}

func baseName(p string) string {
	if p == "/" {
		return "/"
	}
	return path.Base(p)
}
