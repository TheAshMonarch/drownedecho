package coreutils

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

const openReadOnly = 0

type builtinFunc func(ctx context.Context, ec *ExecContext, args []string) int

// safeExecContext returns a non-nil copy of ec with safe defaults for nil I/O and callbacks.
func safeExecContext(ec *ExecContext) *ExecContext {
	if ec == nil {
		return &ExecContext{
			Stdin:  bytes.NewReader(nil),
			Stdout: io.Discard,
			Stderr: io.Discard,
			Cwd:    "/",
			Now:    time.Now,
		}
	}
	cp := *ec
	if cp.Stdin == nil {
		cp.Stdin = bytes.NewReader(nil)
	}
	if cp.Stdout == nil {
		cp.Stdout = io.Discard
	}
	if cp.Stderr == nil {
		cp.Stderr = io.Discard
	}
	if cp.Cwd == "" {
		cp.Cwd = "/"
	} else {
		cp.Cwd = path.Clean(cp.Cwd)
		if !strings.HasPrefix(cp.Cwd, "/") {
			cp.Cwd = "/" + cp.Cwd
		}
	}
	if cp.Now == nil {
		cp.Now = time.Now
	}
	return &cp
}

// resolvePath resolves a virtual path against cwd using path.Clean.
// An empty path yields an empty string so callers report ENOENT.
func resolvePath(cwd, target string) string {
	if target == "" {
		return ""
	}
	if strings.HasPrefix(target, "/") {
		return path.Clean(target)
	}
	if cwd == "" {
		cwd = "/"
	}
	return path.Clean(path.Join(cwd, target))
}

// formatVFSError maps canonical vfs sentinel errors to POSIX stderr messages.
func formatVFSError(err error) string {
	switch {
	case errors.Is(err, vfs.ErrNotExist):
		return "No such file or directory"
	case errors.Is(err, vfs.ErrPermission):
		return "Permission denied"
	case errors.Is(err, vfs.ErrIsDir):
		return "Is a directory"
	case errors.Is(err, vfs.ErrNotDir):
		return "Not a directory"
	case errors.Is(err, vfs.ErrExist):
		return "File exists"
	case errors.Is(err, vfs.ErrSymlinkLoop):
		return "Too many levels of symbolic links"
	case errors.Is(err, vfs.ErrQuotaExceeded):
		return "Disk quota exceeded"
	case errors.Is(err, vfs.ErrReadOnly):
		return "Read-only file system"
	case errors.Is(err, vfs.ErrInvalid):
		return "Invalid argument"
	default:
		return err.Error()
	}
}

func writeErrf(ec *ExecContext, format string, args ...any) {
	fmt.Fprintf(ec.Stderr, format, args...)
}

func invalidOption(ec *ExecContext, cmd string, ch rune) int {
	writeErrf(ec, "%s: invalid option -- '%c'\nTry '%s --help' for more information.\n", cmd, ch, cmd)
	return 2
}

func unrecognizedOption(ec *ExecContext, cmd, opt string) int {
	writeErrf(ec, "%s: unrecognized option '%s'\nTry '%s --help' for more information.\n", cmd, opt, cmd)
	return 2
}

func ctxExitCode(ctx context.Context) int {
	if ctx != nil && errors.Is(ctx.Err(), context.Canceled) {
		return 130
	}
	return 1
}

func requireFS(ec *ExecContext, cmd string) bool {
	if ec.FS == nil {
		writeErrf(ec, "%s: filesystem unavailable\n", cmd)
		return false
	}
	return true
}

// readAllContext reads all bytes from r while checking ctx cancellation between chunks.
func readAllContext(ctx context.Context, r io.Reader) ([]byte, error) {
	var buf bytes.Buffer
	chunk := make([]byte, 32*1024)
	for {
		if ctx != nil {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
		}
		n, err := r.Read(chunk)
		if n > 0 {
			buf.Write(chunk[:n])
		}
		if err != nil {
			if err == io.EOF {
				return buf.Bytes(), nil
			}
			return nil, err
		}
	}
}

// readInputSource reads bytes from either stdin (when name == "-" or empty) or a VFS file.
func readInputSource(ctx context.Context, ec *ExecContext, cmd, name string) ([]byte, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
	}
	if name == "" || name == "-" {
		return readAllContext(ctx, ec.Stdin)
	}
	if ec.FS == nil {
		return nil, errors.New("filesystem unavailable")
	}
	resolved := resolvePath(ec.Cwd, name)
	if resolved == "" {
		return nil, vfs.ErrNotExist
	}
	info, err := ec.FS.Stat(ctx, resolved)
	if err != nil {
		return nil, err
	}
	if info.Type == vfs.NodeDir {
		return nil, vfs.ErrIsDir
	}
	if !hasPermCtx(ctx, ec, info, 4) {
		return nil, vfs.ErrPermission
	}
	rc, err := ec.FS.Open(ctx, resolved, openReadOnly, 0)
	if err != nil {
		return nil, err
	}
	defer rc.Close()
	return readAllContext(ctx, rc)
}

// readAllInputs reads and concatenates multiple file arguments or stdin when args is empty.
func readAllInputs(ctx context.Context, ec *ExecContext, cmd string, files []string) ([]byte, int) {
	if len(files) == 0 {
		data, err := readAllContext(ctx, ec.Stdin)
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				return nil, ctxExitCode(ctx)
			}
			writeErrf(ec, "%s: %s\n", cmd, formatVFSError(err))
			return nil, 1
		}
		return data, 0
	}
	var buf bytes.Buffer
	exitCode := 0
	for _, f := range files {
		if ctx != nil && ctx.Err() != nil {
			return nil, ctxExitCode(ctx)
		}
		data, err := readInputSource(ctx, ec, cmd, f)
		if err != nil {
			if ctx != nil && ctx.Err() != nil {
				return nil, ctxExitCode(ctx)
			}
			writeErrf(ec, "%s: %s: %s\n", cmd, f, formatVFSError(err))
			exitCode = 1
			continue
		}
		buf.Write(data)
	}
	return buf.Bytes(), exitCode
}

type groupEntry struct {
	gid     uint32
	name    string
	members []string
}

type identityDB struct {
	users            map[uint32]string
	uidByName        map[string]uint32
	primaryGIDByName map[string]uint32
	groups           map[uint32]string
	gidByName        map[string]uint32
	groupList        []groupEntry
}

func readVFSOptional(ctx context.Context, ec *ExecContext, p string) ([]byte, bool) {
	if ec == nil || ec.FS == nil {
		return nil, false
	}
	info, err := ec.FS.Stat(ctx, p)
	if err != nil || info.Type == vfs.NodeDir || !hasPerm(info, ec.UID, ec.GID, 4) {
		return nil, false
	}
	rc, err := ec.FS.Open(ctx, p, openReadOnly, 0)
	if err != nil {
		return nil, false
	}
	defer rc.Close()
	data, err := readAllContext(ctx, rc)
	if err != nil {
		return nil, false
	}
	return data, true
}

func loadIdentityDB(ctx context.Context, ec *ExecContext) *identityDB {
	db := &identityDB{
		users:            make(map[uint32]string),
		uidByName:        make(map[string]uint32),
		primaryGIDByName: make(map[string]uint32),
		groups:           make(map[uint32]string),
		gidByName:        make(map[string]uint32),
	}
	if passwdData, ok := readVFSOptional(ctx, ec, "/etc/passwd"); ok {
		for _, line := range splitLines(passwdData) {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 4 || parts[0] == "" {
				continue
			}
			uid64, err1 := strconv.ParseUint(parts[2], 10, 32)
			gid64, err2 := strconv.ParseUint(parts[3], 10, 32)
			if err1 != nil || err2 != nil {
				continue
			}
			uid := uint32(uid64)
			gid := uint32(gid64)
			if _, exists := db.users[uid]; !exists {
				db.users[uid] = parts[0]
			}
			if _, exists := db.uidByName[parts[0]]; !exists {
				db.uidByName[parts[0]] = uid
				db.primaryGIDByName[parts[0]] = gid
			}
		}
	}
	if groupData, ok := readVFSOptional(ctx, ec, "/etc/group"); ok {
		for _, line := range splitLines(groupData) {
			line = strings.TrimSpace(strings.TrimSuffix(line, "\r"))
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			parts := strings.Split(line, ":")
			if len(parts) < 3 || parts[0] == "" {
				continue
			}
			gid64, err := strconv.ParseUint(parts[2], 10, 32)
			if err != nil {
				continue
			}
			gid := uint32(gid64)
			if _, exists := db.groups[gid]; !exists {
				db.groups[gid] = parts[0]
			}
			if _, exists := db.gidByName[parts[0]]; !exists {
				db.gidByName[parts[0]] = gid
			}
			var members []string
			if len(parts) >= 4 && parts[3] != "" {
				for _, m := range strings.Split(parts[3], ",") {
					m = strings.TrimSpace(m)
					if m != "" {
						members = append(members, m)
					}
				}
			}
			db.groupList = append(db.groupList, groupEntry{
				gid:     gid,
				name:    parts[0],
				members: members,
			})
		}
	}
	return db
}

func (db *identityDB) userName(ec *ExecContext, uid uint32) string {
	if db != nil {
		if name, ok := db.users[uid]; ok {
			return name
		}
	}
	return effectiveUserName(ec, uid)
}

func (db *identityDB) groupName(ec *ExecContext, gid uint32) string {
	if db != nil {
		if name, ok := db.groups[gid]; ok {
			return name
		}
	}
	return effectiveGroupName(ec, gid)
}

func (db *identityDB) groupsForUser(ec *ExecContext, uname string, primaryGID uint32) []groupEntry {
	res := []groupEntry{{gid: primaryGID, name: db.groupName(ec, primaryGID)}}
	if db == nil || uname == "" {
		return res
	}
	seen := map[uint32]bool{primaryGID: true}
	for _, g := range db.groupList {
		if seen[g.gid] {
			continue
		}
		for _, m := range g.members {
			if m == uname {
				res = append(res, groupEntry{gid: g.gid, name: g.name})
				seen[g.gid] = true
				break
			}
		}
	}
	return res
}

// effectiveUserName returns the user display name for UID.
func effectiveUserName(ec *ExecContext, uid uint32) string {
	if uid == 0 {
		return "root"
	}
	if ec != nil && ec.User != "" && uid == ec.UID {
		return ec.User
	}
	return strconv.FormatUint(uint64(uid), 10)
}

// effectiveGroupName returns the group display name for GID.
func effectiveGroupName(ec *ExecContext, gid uint32) string {
	if gid == 0 {
		return "root"
	}
	if ec != nil && ec.User != "" && gid == ec.GID {
		return ec.User
	}
	return strconv.FormatUint(uint64(gid), 10)
}

// hasPerm checks whether uid/gid has the requested r(4)/w(2)/x(1) permission bit on inode.
func hasPerm(inode *vfs.Inode, uid, gid uint32, want fs.FileMode) bool {
	if uid == 0 {
		return true
	}
	perm := inode.Mode.Perm()
	var shift uint
	switch {
	case uid == inode.UID:
		shift = 6
	case gid == inode.GID:
		shift = 3
	default:
		shift = 0
	}
	return ((perm >> shift) & want) == want
}

// hasPermCtx checks permissions while also honoring supplementary /etc/group memberships.
func hasPermCtx(ctx context.Context, ec *ExecContext, inode *vfs.Inode, want fs.FileMode) bool {
	if ec == nil {
		return hasPerm(inode, 0, 0, want)
	}
	if ec.UID == 0 {
		return true
	}
	perm := inode.Mode.Perm()
	if ec.UID == inode.UID {
		return ((perm >> 6) & want) == want
	}
	grpOK := ((perm >> 3) & want) == want
	othOK := (perm & want) == want
	if ec.GID == inode.GID {
		return grpOK
	}
	if grpOK == othOK {
		return othOK
	}
	db := loadIdentityDB(ctx, ec)
	uname := db.userName(ec, ec.UID)
	for _, g := range db.groupsForUser(ec, uname, ec.GID) {
		if g.gid == inode.GID {
			return grpOK
		}
	}
	return othOK
}

// formatModeString formats an Inode type and permission bits as a 10-character POSIX ls mode string.
func formatModeString(inode *vfs.Inode) string {
	var b [10]byte
	switch inode.Type {
	case vfs.NodeDir:
		b[0] = 'd'
	case vfs.NodeSymlink:
		b[0] = 'l'
	default:
		b[0] = '-'
	}
	p := inode.Mode
	rwx := [9]struct {
		bit  fs.FileMode
		char byte
	}{
		{0400, 'r'}, {0200, 'w'}, {0100, 'x'},
		{0040, 'r'}, {0020, 'w'}, {0010, 'x'},
		{0004, 'r'}, {0002, 'w'}, {0001, 'x'},
	}
	for i, spec := range rwx {
		if p&spec.bit != 0 {
			b[i+1] = spec.char
		} else {
			b[i+1] = '-'
		}
	}
	if p&fs.ModeSetuid != 0 {
		if p&0100 != 0 {
			b[3] = 's'
		} else {
			b[3] = 'S'
		}
	}
	if p&fs.ModeSetgid != 0 {
		if p&0010 != 0 {
			b[6] = 's'
		} else {
			b[6] = 'S'
		}
	}
	if p&fs.ModeSticky != 0 {
		if p&0001 != 0 {
			b[9] = 't'
		} else {
			b[9] = 'T'
		}
	}
	return string(b[:])
}

// splitLinesPreserve splits data into lines without trailing '\n', returning whether
// the final line was terminated by '\n'. Empty data returns nil, false.
func splitLines(data []byte) []string {
	if len(data) == 0 {
		return nil
	}
	s := string(data)
	s = strings.TrimSuffix(s, "\n")
	return strings.Split(s, "\n")
}

// splitLinesRaw splits data into raw line slices including their trailing '\n' (if present).
func splitLinesRaw(data []byte) [][]byte {
	if len(data) == 0 {
		return nil
	}
	var lines [][]byte
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, data[start:i+1])
			start = i + 1
		}
	}
	if start < len(data) {
		lines = append(lines, data[start:])
	}
	return lines
}
