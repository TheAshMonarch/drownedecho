package coreutils

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func cmdPwd(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			break
		}
		if strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "pwd", arg)
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				if ch != 'L' && ch != 'P' {
					return invalidOption(ec, "pwd", ch)
				}
			}
			continue
		}
		// POSIX pwd ignores positional arguments or prints cwd.
	}
	fmt.Fprintln(ec.Stdout, ec.Cwd)
	return 0
}

func cmdCd(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	if !requireFS(ec, "cd") {
		return 1
	}
	var targetArg string
	printDir := false

	idx := 0
	for idx < len(args) {
		arg := args[idx]
		if arg == "--" {
			idx++
			break
		}
		if strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "cd", arg)
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				if ch != 'L' && ch != 'P' {
					return invalidOption(ec, "cd", ch)
				}
			}
			idx++
			continue
		}
		break
	}
	rest := args[idx:]
	if len(rest) > 1 {
		writeErrf(ec, "cd: too many arguments\n")
		return 1
	}
	if len(rest) == 0 || rest[0] == "~" {
		home := ""
		if ec.Env != nil {
			home = ec.Env["HOME"]
		}
		if home == "" {
			home = "/"
		}
		targetArg = home
	} else if rest[0] == "-" {
		old := ""
		if ec.Env != nil {
			old = ec.Env["OLDPWD"]
		}
		if old == "" {
			writeErrf(ec, "cd: OLDPWD not set\n")
			return 1
		}
		targetArg = old
		printDir = true
	} else {
		targetArg = rest[0]
	}

	resolved := resolvePath(ec.Cwd, targetArg)
	if resolved == "" {
		writeErrf(ec, "cd: %s: %s\n", targetArg, formatVFSError(vfs.ErrNotExist))
		return 1
	}

	info, err := ec.FS.Stat(ctx, resolved)
	if err != nil {
		writeErrf(ec, "cd: %s: %s\n", targetArg, formatVFSError(err))
		return 1
	}
	if info.Type != vfs.NodeDir {
		writeErrf(ec, "cd: %s: %s\n", targetArg, formatVFSError(vfs.ErrNotDir))
		return 1
	}
	if !hasPerm(info, ec.UID, ec.GID, 1) {
		writeErrf(ec, "cd: %s: %s\n", targetArg, formatVFSError(vfs.ErrPermission))
		return 1
	}

	prev := ec.Cwd
	if ec.SetEnv != nil {
		ec.SetEnv("OLDPWD", prev)
		ec.SetEnv("PWD", resolved)
	}
	if ec.SetCwd != nil {
		ec.SetCwd(resolved)
	}
	if printDir {
		fmt.Fprintln(ec.Stdout, resolved)
	}
	return 0
}

type lsOpts struct {
	long      bool
	all       bool
	onePer    bool
	recursive bool
}

func cmdLs(ctx context.Context, ec *ExecContext, args []string) int {
	if !requireFS(ec, "ls") {
		return 1
	}
	var opts lsOpts
	var targets []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "ls", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'l':
					opts.long = true
				case 'a':
					opts.all = true
				case '1':
					opts.onePer = true
				case 'R':
					opts.recursive = true
				default:
					return invalidOption(ec, "ls", ch)
				}
			}
			continue
		}
		targets = append(targets, arg)
	}

	if len(targets) == 0 {
		targets = []string{"."}
	}

	var idDB *identityDB
	if opts.long {
		idDB = loadIdentityDB(ctx, ec)
	}
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}

	type targetEntry struct {
		display string
		path    string
		info    *vfs.Inode
	}

	var fileEntries []targetEntry
	var dirEntries []targetEntry
	exitCode := 0

	for _, t := range targets {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		resolved := resolvePath(ec.Cwd, t)
		if resolved == "" {
			writeErrf(ec, "ls: cannot access '%s': %s\n", t, formatVFSError(vfs.ErrNotExist))
			exitCode = 1
			continue
		}
		// With -l, Lstat keeps symlinks as symlinks unless it is a directory with trailing slash.
		var info *vfs.Inode
		var err error
		if opts.long && !strings.HasSuffix(t, "/") {
			info, err = ec.FS.Lstat(ctx, resolved)
		} else {
			info, err = ec.FS.Stat(ctx, resolved)
			if errors.Is(err, vfs.ErrNotExist) && !strings.HasSuffix(t, "/") {
				// Dangling symlink fallback to Lstat.
				if linfo, lerr := ec.FS.Lstat(ctx, resolved); lerr == nil && linfo.Type == vfs.NodeSymlink {
					info = linfo
					err = nil
				}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "ls: cannot access '%s': %s\n", t, formatVFSError(err))
			exitCode = 1
			continue
		}
		if info.Type == vfs.NodeDir {
			dirEntries = append(dirEntries, targetEntry{display: t, path: resolved, info: info})
		} else {
			fileEntries = append(fileEntries, targetEntry{display: t, path: resolved, info: info})
		}
	}

	printedSomething := false
	for _, f := range fileEntries {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		printLsEntry(ec, idDB, f.display, f.info, opts)
		printedSomething = true
	}

	multipleTargets := len(targets) > 1
	for i, d := range dirEntries {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		if printedSomething || i > 0 {
			fmt.Fprintln(ec.Stdout)
		}
		if code := listDir(ctx, ec, idDB, d.display, d.path, d.info, opts, multipleTargets || opts.recursive); code != 0 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			exitCode = code
		}
		printedSomething = true
	}

	return exitCode
}

func listDir(ctx context.Context, ec *ExecContext, idDB *identityDB, displayPath, resolvedPath string, dirInfo *vfs.Inode, opts lsOpts, showHeader bool) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	if showHeader {
		fmt.Fprintf(ec.Stdout, "%s:\n", displayPath)
	}
	if !hasPerm(dirInfo, ec.UID, ec.GID, 4) {
		writeErrf(ec, "ls: cannot open directory '%s': %s\n", displayPath, formatVFSError(vfs.ErrPermission))
		return 1
	}
	entries, err := ec.FS.ReadDir(ctx, resolvedPath)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "ls: cannot open directory '%s': %s\n", displayPath, formatVFSError(err))
		return 1
	}

	exitCode := 0
	var visible []*vfs.Inode
	seen := make(map[string]bool)

	if opts.all {
		dot := *dirInfo
		dot.Name = "."
		dot.Type = vfs.NodeDir
		visible = append(visible, &dot)
		seen["."] = true

		parentPath := path.Dir(resolvedPath)
		parentInfo, pErr := ec.FS.Stat(ctx, parentPath)
		if pErr == nil {
			dotdot := *parentInfo
			dotdot.Name = ".."
			dotdot.Type = vfs.NodeDir
			visible = append(visible, &dotdot)
		} else {
			dotdot := *dirInfo
			dotdot.Name = ".."
			dotdot.Type = vfs.NodeDir
			visible = append(visible, &dotdot)
		}
		seen[".."] = true
	}

	for _, e := range entries {
		if seen[e.Name] {
			continue
		}
		if !opts.all && strings.HasPrefix(e.Name, ".") {
			continue
		}
		seen[e.Name] = true
		visible = append(visible, e)
	}

	sort.Slice(visible, func(i, j int) bool {
		return visible[i].Name < visible[j].Name
	})

	if opts.long {
		var totalBlocks int64
		for _, e := range visible {
			sz := int64(len(e.Content))
			if e.Type == vfs.NodeSymlink {
				sz = int64(len(e.Target))
			}
			totalBlocks += (sz + 1023) / 1024
		}
		fmt.Fprintf(ec.Stdout, "total %d\n", totalBlocks)
	}

	var subdirs []*vfs.Inode
	for i, e := range visible {
		if i&255 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		printLsEntry(ec, idDB, e.Name, e, opts)
		if opts.recursive && e.Type == vfs.NodeDir && e.Name != "." && e.Name != ".." {
			subdirs = append(subdirs, e)
		}
	}

	if opts.recursive {
		for _, sub := range subdirs {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			fmt.Fprintln(ec.Stdout)
			subDisplay := joinDisplayPath(displayPath, sub.Name)
			subResolved := path.Join(resolvedPath, sub.Name)
			if code := listDir(ctx, ec, idDB, subDisplay, subResolved, sub, opts, true); code != 0 {
				if ctx.Err() != nil {
					return ctxExitCode(ctx)
				}
				exitCode = code
			}
		}
	}
	return exitCode
}

func joinDisplayPath(base, name string) string {
	if base == "/" {
		return "/" + name
	}
	return strings.TrimRight(base, "/") + "/" + name
}

func printLsEntry(ec *ExecContext, idDB *identityDB, displayName string, inode *vfs.Inode, opts lsOpts) {
	if !opts.long {
		fmt.Fprintln(ec.Stdout, displayName)
		return
	}
	nlink := 1
	if inode.Type == vfs.NodeDir {
		nlink = 2
	}
	size := len(inode.Content)
	if inode.Type == vfs.NodeSymlink {
		size = len(inode.Target)
	}
	user := idDB.userName(ec, inode.UID)
	group := idDB.groupName(ec, inode.GID)
	mtime := inode.ModTime.UTC().Format("Jan _2 15:04")
	nameOut := displayName
	if inode.Type == vfs.NodeSymlink {
		nameOut = fmt.Sprintf("%s -> %s", displayName, inode.Target)
	}
	fmt.Fprintf(ec.Stdout, "%s %2d %-8s %-8s %6d %s %s\n",
		formatModeString(inode), nlink, user, group, size, mtime, nameOut)
}

func cmdStat(ctx context.Context, ec *ExecContext, args []string) int {
	if !requireFS(ec, "stat") {
		return 1
	}
	dereference := false
	var targets []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "stat", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'L':
					dereference = true
				default:
					return invalidOption(ec, "stat", ch)
				}
			}
			continue
		}
		targets = append(targets, arg)
	}

	if len(targets) == 0 {
		writeErrf(ec, "stat: missing operand\n")
		return 2
	}

	idDB := loadIdentityDB(ctx, ec)
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}

	exitCode := 0
	for _, t := range targets {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		resolved := resolvePath(ec.Cwd, t)
		if resolved == "" {
			writeErrf(ec, "stat: cannot stat '%s': %s\n", t, formatVFSError(vfs.ErrNotExist))
			exitCode = 1
			continue
		}
		var info *vfs.Inode
		var err error
		if dereference {
			info, err = ec.FS.Stat(ctx, resolved)
		} else {
			info, err = ec.FS.Lstat(ctx, resolved)
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "stat: cannot stat '%s': %s\n", t, formatVFSError(err))
			exitCode = 1
			continue
		}
		typeDesc := "regular file"
		size := len(info.Content)
		fileLine := t
		switch info.Type {
		case vfs.NodeDir:
			typeDesc = "directory"
		case vfs.NodeSymlink:
			typeDesc = "symbolic link"
			size = len(info.Target)
			fileLine = fmt.Sprintf("%s -> %s", t, info.Target)
		case vfs.NodeDynamic:
			typeDesc = "character special file"
		}
		blocks := (size + 511) / 512
		if blocks == 0 && size > 0 {
			blocks = 1
		}
		permBits := info.Mode & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
		octalMode := uint32(permBits & fs.ModePerm)
		if info.Mode&fs.ModeSetuid != 0 {
			octalMode |= 04000
		}
		if info.Mode&fs.ModeSetgid != 0 {
			octalMode |= 02000
		}
		if info.Mode&fs.ModeSticky != 0 {
			octalMode |= 01000
		}
		nlink := 1
		if info.Type == vfs.NodeDir {
			nlink = 2
		}
		fmt.Fprintf(ec.Stdout, "  File: %s\n", fileLine)
		fmt.Fprintf(ec.Stdout, "  Size: %-10d\tBlocks: %-10d IO Block: 4096   %s\n", size, blocks, typeDesc)
		fmt.Fprintf(ec.Stdout, " Inode: %-10d\tLinks: %d\n", info.ID, nlink)
		fmt.Fprintf(ec.Stdout, "Access: (%04o/%s)  Uid: (%5d/%8s)   Gid: (%5d/%8s)\n",
			octalMode, formatModeString(info),
			info.UID, idDB.userName(ec, info.UID),
			info.GID, idDB.groupName(ec, info.GID))
		fmt.Fprintf(ec.Stdout, "Modify: %s\n", info.ModTime.UTC().Format("2006-01-02 15:04:05.000000000 -0700"))
	}
	return exitCode
}

type findOpts struct {
	hasName     bool
	namePattern string
	hasType     bool
	nodeType    string
	hasMaxDepth bool
	maxDepth    int
}

func cmdFind(ctx context.Context, ec *ExecContext, args []string) int {
	if !requireFS(ec, "find") {
		return 1
	}
	var paths []string
	var opts findOpts

	i := 0
	for i < len(args) {
		arg := args[i]
		if strings.HasPrefix(arg, "-") {
			break
		}
		paths = append(paths, arg)
		i++
	}
	if len(paths) == 0 {
		paths = []string{"."}
	}

	for i < len(args) {
		flag := args[i]
		switch flag {
		case "-name":
			if i+1 >= len(args) {
				writeErrf(ec, "find: missing argument to `-name'\n")
				return 2
			}
			opts.hasName = true
			opts.namePattern = args[i+1]
			i += 2
		case "-type":
			if i+1 >= len(args) {
				writeErrf(ec, "find: missing argument to `-type'\n")
				return 2
			}
			t := args[i+1]
			if t != "f" && t != "d" && t != "l" {
				writeErrf(ec, "find: Unknown argument to -type: %s\n", t)
				return 2
			}
			opts.hasType = true
			opts.nodeType = t
			i += 2
		case "-maxdepth":
			if i+1 >= len(args) {
				writeErrf(ec, "find: missing argument to `-maxdepth'\n")
				return 2
			}
			n, err := strconv.Atoi(args[i+1])
			if err != nil || n < 0 {
				writeErrf(ec, "find: Expected a non-negative integer argument to -maxdepth, got `%s'\n", args[i+1])
				return 2
			}
			opts.hasMaxDepth = true
			opts.maxDepth = n
			i += 2
		default:
			if strings.HasPrefix(flag, "--") && len(flag) > 2 {
				return unrecognizedOption(ec, "find", flag)
			}
			if len(flag) == 2 && strings.HasPrefix(flag, "-") {
				return invalidOption(ec, "find", rune(flag[1]))
			}
			writeErrf(ec, "find: unknown predicate `%s'\nTry 'find --help' for more information.\n", flag)
			return 2
		}
	}

	exitCode := 0
	for _, root := range paths {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		resolved := resolvePath(ec.Cwd, root)
		if resolved == "" {
			writeErrf(ec, "find: '%s': %s\n", root, formatVFSError(vfs.ErrNotExist))
			exitCode = 1
			continue
		}
		info, err := ec.FS.Lstat(ctx, resolved)
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "find: '%s': %s\n", root, formatVFSError(err))
			exitCode = 1
			continue
		}
		if code := walkFind(ctx, ec, root, resolved, info, 0, opts); code != 0 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			exitCode = code
		}
	}
	return exitCode
}

func walkFind(ctx context.Context, ec *ExecContext, displayPath, resolvedPath string, info *vfs.Inode, depth int, opts findOpts) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	if findMatches(displayPath, info, opts) {
		fmt.Fprintln(ec.Stdout, displayPath)
	}
	if info.Type != vfs.NodeDir {
		return 0
	}
	if opts.hasMaxDepth && depth >= opts.maxDepth {
		return 0
	}
	if !hasPerm(info, ec.UID, ec.GID, 4) {
		writeErrf(ec, "find: '%s': %s\n", displayPath, formatVFSError(vfs.ErrPermission))
		return 1
	}

	entries, err := ec.FS.ReadDir(ctx, resolvedPath)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "find: '%s': %s\n", displayPath, formatVFSError(err))
		return 1
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name < entries[j].Name
	})

	exitCode := 0
	for _, e := range entries {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		if e.Name == "." || e.Name == ".." {
			continue
		}
		childDisplay := joinDisplayPath(displayPath, e.Name)
		childResolved := path.Join(resolvedPath, e.Name)
		if code := walkFind(ctx, ec, childDisplay, childResolved, e, depth+1, opts); code != 0 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			exitCode = code
		}
	}
	return exitCode
}

func findMatches(displayPath string, info *vfs.Inode, opts findOpts) bool {
	if opts.hasType {
		switch opts.nodeType {
		case "f":
			if info.Type != vfs.NodeFile && info.Type != vfs.NodeDynamic {
				return false
			}
		case "d":
			if info.Type != vfs.NodeDir {
				return false
			}
		case "l":
			if info.Type != vfs.NodeSymlink {
				return false
			}
		}
	}
	if opts.hasName {
		base := path.Base(displayPath)
		matched, err := path.Match(opts.namePattern, base)
		if err != nil || !matched {
			return false
		}
	}
	return true
}

func cmdChmod(ctx context.Context, ec *ExecContext, args []string) int {
	if !requireFS(ec, "chmod") {
		return 1
	}
	recursive := false
	var rest []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "chmod", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if isChmodSymbolicStart(arg) {
				parseFlags = false
				rest = append(rest, arg)
				continue
			}
			for _, ch := range arg[1:] {
				if ch == 'R' {
					recursive = true
				} else {
					return invalidOption(ec, "chmod", ch)
				}
			}
			continue
		}
		parseFlags = false
		rest = append(rest, arg)
	}

	if len(rest) < 2 {
		writeErrf(ec, "chmod: missing operand\n")
		return 2
	}

	modeSpec := rest[0]
	targets := rest[1:]

	// Validate modeSpec upfront before mutating any file.
	if _, err := computeChmodMode(0, modeSpec); err != nil {
		writeErrf(ec, "chmod: invalid mode: '%s'\n", modeSpec)
		return 2
	}

	exitCode := 0
	for _, t := range targets {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		resolved := resolvePath(ec.Cwd, t)
		if resolved == "" {
			writeErrf(ec, "chmod: cannot access '%s': %s\n", t, formatVFSError(vfs.ErrNotExist))
			exitCode = 1
			continue
		}
		if code := applyChmod(ctx, ec, t, resolved, modeSpec, recursive); code != 0 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			exitCode = code
		}
	}
	return exitCode
}

func applyChmod(ctx context.Context, ec *ExecContext, display, resolved, modeSpec string, recursive bool) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	info, err := ec.FS.Stat(ctx, resolved)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "chmod: cannot access '%s': %s\n", display, formatVFSError(err))
		return 1
	}
	if ec.UID != 0 && ec.UID != info.UID {
		writeErrf(ec, "chmod: changing permissions of '%s': %s\n", display, formatVFSError(vfs.ErrPermission))
		return 1
	}
	newMode, err := computeChmodMode(info.Mode, modeSpec)
	if err != nil {
		writeErrf(ec, "chmod: invalid mode: '%s'\n", modeSpec)
		return 2
	}
	if err := ec.FS.Chmod(ctx, resolved, newMode); err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "chmod: changing permissions of '%s': %s\n", display, formatVFSError(err))
		return 1
	}
	if !recursive || info.Type != vfs.NodeDir {
		return 0
	}
	if !hasPerm(info, ec.UID, ec.GID, 4) {
		writeErrf(ec, "chmod: cannot read directory '%s': %s\n", display, formatVFSError(vfs.ErrPermission))
		return 1
	}
	entries, err := ec.FS.ReadDir(ctx, resolved)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "chmod: cannot read directory '%s': %s\n", display, formatVFSError(err))
		return 1
	}
	exitCode := 0
	for _, e := range entries {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		if e.Name == "." || e.Name == ".." || e.Type == vfs.NodeSymlink {
			continue
		}
		if code := applyChmod(ctx, ec, joinDisplayPath(display, e.Name), path.Join(resolved, e.Name), modeSpec, true); code != 0 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			exitCode = code
		}
	}
	return exitCode
}

func isChmodSymbolicStart(arg string) bool {
	if len(arg) < 2 || (arg[0] != '-' && arg[0] != '+' && arg[0] != '=') {
		return false
	}
	for _, ch := range arg[1:] {
		switch ch {
		case 'r', 'w', 'x', 's', 't', ',':
		default:
			return false
		}
	}
	return true
}

func computeChmodMode(current fs.FileMode, spec string) (fs.FileMode, error) {
	if spec == "" {
		return 0, vfs.ErrInvalid
	}
	// Octal mode: 1-4 digits of 0-7.
	isOctal := len(spec) <= 4
	for i := 0; i < len(spec) && isOctal; i++ {
		if spec[i] < '0' || spec[i] > '7' {
			isOctal = false
		}
	}
	if isOctal {
		val, err := strconv.ParseUint(spec, 8, 32)
		if err != nil {
			return 0, vfs.ErrInvalid
		}
		var m fs.FileMode = fs.FileMode(val & 0777)
		if val&04000 != 0 {
			m |= fs.ModeSetuid
		}
		if val&02000 != 0 {
			m |= fs.ModeSetgid
		}
		if val&01000 != 0 {
			m |= fs.ModeSticky
		}
		return m, nil
	}

	// Symbolic mode: comma-separated clauses [ugoa]*([+-=][rwxst]*)+
	perm := current & (fs.ModePerm | fs.ModeSetuid | fs.ModeSetgid | fs.ModeSticky)
	clauses := strings.Split(spec, ",")
	for _, clause := range clauses {
		if clause == "" {
			return 0, vfs.ErrInvalid
		}
		idx := 0
		var whoMask uint8
		for idx < len(clause) {
			switch clause[idx] {
			case 'u':
				whoMask |= 4
			case 'g':
				whoMask |= 2
			case 'o':
				whoMask |= 1
			case 'a':
				whoMask |= 7
			default:
				goto parseOps
			}
			idx++
		}
	parseOps:
		if whoMask == 0 {
			whoMask = 7
		}
		if idx >= len(clause) {
			return 0, vfs.ErrInvalid
		}
		for idx < len(clause) {
			op := clause[idx]
			if op != '+' && op != '-' && op != '=' {
				return 0, vfs.ErrInvalid
			}
			idx++
			var rwxBits fs.FileMode
			var specialBits fs.FileMode
			for idx < len(clause) && clause[idx] != '+' && clause[idx] != '-' && clause[idx] != '=' {
				switch clause[idx] {
				case 'r':
					rwxBits |= 4
				case 'w':
					rwxBits |= 2
				case 'x':
					rwxBits |= 1
				case 's':
					if whoMask&4 != 0 {
						specialBits |= fs.ModeSetuid
					}
					if whoMask&2 != 0 {
						specialBits |= fs.ModeSetgid
					}
				case 't':
					specialBits |= fs.ModeSticky
				default:
					return 0, vfs.ErrInvalid
				}
				idx++
			}
			var targetBits fs.FileMode
			var clearMask fs.FileMode
			if whoMask&4 != 0 {
				targetBits |= rwxBits << 6
				clearMask |= 0700
			}
			if whoMask&2 != 0 {
				targetBits |= rwxBits << 3
				clearMask |= 0070
			}
			if whoMask&1 != 0 {
				targetBits |= rwxBits
				clearMask |= 0007
			}
			targetBits |= specialBits
			switch op {
			case '+':
				perm |= targetBits
			case '-':
				perm &^= targetBits
			case '=':
				perm = (perm &^ clearMask) | targetBits
			}
		}
	}
	return perm, nil
}

func cmdChown(ctx context.Context, ec *ExecContext, args []string) int {
	if !requireFS(ec, "chown") {
		return 1
	}
	recursive := false
	var rest []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "chown", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				if ch == 'R' {
					recursive = true
				} else {
					return invalidOption(ec, "chown", ch)
				}
			}
			continue
		}
		parseFlags = false
		rest = append(rest, arg)
	}

	if len(rest) < 2 {
		writeErrf(ec, "chown: missing operand\n")
		return 2
	}

	ownerSpec := rest[0]
	targets := rest[1:]

	idDB := loadIdentityDB(ctx, ec)
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	hasUID, uidVal, hasGID, gidVal, ok := parseOwnerSpec(ec, idDB, ownerSpec)
	if !ok {
		writeErrf(ec, "chown: invalid spec: '%s'\n", ownerSpec)
		return 2
	}

	exitCode := 0
	for _, t := range targets {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		resolved := resolvePath(ec.Cwd, t)
		if resolved == "" {
			writeErrf(ec, "chown: cannot access '%s': %s\n", t, formatVFSError(vfs.ErrNotExist))
			exitCode = 1
			continue
		}
		if code := applyChown(ctx, ec, t, resolved, hasUID, uidVal, hasGID, gidVal, recursive); code != 0 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			exitCode = code
		}
	}
	return exitCode
}

func applyChown(ctx context.Context, ec *ExecContext, display, resolved string, hasUID bool, uidVal uint32, hasGID bool, gidVal uint32, recursive bool) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	info, err := ec.FS.Stat(ctx, resolved)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "chown: cannot access '%s': %s\n", display, formatVFSError(err))
		return 1
	}
	if ec.UID != 0 {
		writeErrf(ec, "chown: changing ownership of '%s': %s\n", display, formatVFSError(vfs.ErrPermission))
		return 1
	}
	newUID := info.UID
	if hasUID {
		newUID = uidVal
	}
	newGID := info.GID
	if hasGID {
		newGID = gidVal
	}
	if err := ec.FS.Chown(ctx, resolved, newUID, newGID); err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "chown: changing ownership of '%s': %s\n", display, formatVFSError(err))
		return 1
	}
	if !recursive || info.Type != vfs.NodeDir {
		return 0
	}
	entries, err := ec.FS.ReadDir(ctx, resolved)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "chown: cannot read directory '%s': %s\n", display, formatVFSError(err))
		return 1
	}
	exitCode := 0
	for _, e := range entries {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		if e.Name == "." || e.Name == ".." || e.Type == vfs.NodeSymlink {
			continue
		}
		if code := applyChown(ctx, ec, joinDisplayPath(display, e.Name), path.Join(resolved, e.Name), hasUID, uidVal, hasGID, gidVal, true); code != 0 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			exitCode = code
		}
	}
	return exitCode
}

func parseOwnerSpec(ec *ExecContext, idDB *identityDB, spec string) (hasUID bool, uid uint32, hasGID bool, gid uint32, ok bool) {
	if spec == "" {
		return false, 0, false, 0, false
	}
	parts := strings.SplitN(spec, ":", 2)
	uStr := parts[0]
	if uStr != "" {
		u, err := parseIDToken(ec, idDB, uStr, true)
		if err != nil {
			return false, 0, false, 0, false
		}
		hasUID = true
		uid = u
	}
	if len(parts) == 2 && parts[1] != "" {
		g, err := parseIDToken(ec, idDB, parts[1], false)
		if err != nil {
			return false, 0, false, 0, false
		}
		hasGID = true
		gid = g
	}
	if !hasUID && !hasGID {
		return false, 0, false, 0, false
	}
	return hasUID, uid, hasGID, gid, true
}

func parseIDToken(ec *ExecContext, idDB *identityDB, tok string, isUser bool) (uint32, error) {
	if idDB != nil {
		if isUser {
			if u, ok := idDB.uidByName[tok]; ok {
				return u, nil
			}
		} else {
			if g, ok := idDB.gidByName[tok]; ok {
				return g, nil
			}
		}
	}
	if tok == "root" {
		return 0, nil
	}
	if ec != nil && ec.User != "" && tok == ec.User {
		if isUser {
			return ec.UID, nil
		}
		return ec.GID, nil
	}
	v, err := strconv.ParseUint(tok, 10, 32)
	if err != nil {
		return 0, err
	}
	return uint32(v), nil
}
