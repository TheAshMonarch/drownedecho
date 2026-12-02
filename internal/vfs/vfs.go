package vfs

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"time"
)

// NodeType classifies virtual filesystem inodes.
type NodeType uint8

const (
	NodeFile NodeType = iota
	NodeDir
	NodeSymlink
	NodeDynamic
)

// Canonical sentinel errors mapped by coreutils and shell to POSIX stderr messages.
var (
	ErrNotExist      = errors.New("no such file or directory")
	ErrPermission    = errors.New("permission denied")
	ErrIsDir         = errors.New("is a directory")
	ErrNotDir        = errors.New("not a directory")
	ErrExist         = errors.New("file exists")
	ErrSymlinkLoop   = errors.New("too many levels of symbolic links")
	ErrQuotaExceeded = errors.New("session write quota exceeded")
	ErrReadOnly      = errors.New("read-only file system")
	ErrInvalid       = errors.New("invalid argument")
)

// MaxSymlinkDepth bounds symlink traversal to prevent infinite loops.
const MaxSymlinkDepth = 8

// Inode represents a virtual file, directory, symlink, or dynamic hook node.
type Inode struct {
	ID       uint64
	Name     string
	Type     NodeType
	Mode     fs.FileMode
	UID      uint32
	GID      uint32
	ModTime  time.Time
	Content  []byte
	Target   string
	Children map[string]*Inode
	HookID   string
}

// FileSystem defines the sandboxed virtual filesystem contract shared by vfs, shell, and coreutils.
type FileSystem interface {
	Stat(ctx context.Context, path string) (*Inode, error)
	Lstat(ctx context.Context, path string) (*Inode, error)
	ReadDir(ctx context.Context, path string) ([]*Inode, error)
	Open(ctx context.Context, path string, flags int, perm fs.FileMode) (io.ReadWriteCloser, error)
	Mkdir(ctx context.Context, path string, perm fs.FileMode) error
	Chmod(ctx context.Context, path string, mode fs.FileMode) error
	Chown(ctx context.Context, path string, uid, gid uint32) error
	Remove(ctx context.Context, path string) error
	Snapshot() ([]byte, error)
}
