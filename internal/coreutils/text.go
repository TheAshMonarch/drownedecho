package coreutils

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func cmdCat(ctx context.Context, ec *ExecContext, args []string) int {
	numberLines := false
	var files []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "cat", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'n':
					numberLines = true
				default:
					return invalidOption(ec, "cat", ch)
				}
			}
			continue
		}
		files = append(files, arg)
	}

	if len(files) == 0 {
		files = []string{"-"}
	}

	exitCode := 0
	lineNum := 1
	for _, f := range files {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		data, err := readInputSource(ctx, ec, "cat", f)
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "cat: %s: %s\n", f, formatVFSError(err))
			exitCode = 1
			continue
		}
		if !numberLines {
			_, _ = ec.Stdout.Write(data)
			continue
		}
		for idx, line := range splitLinesRaw(data) {
			if idx&1023 == 0 && ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			fmt.Fprintf(ec.Stdout, "%6d\t%s", lineNum, string(line))
			lineNum++
		}
	}
	return exitCode
}

func parseLineCountArg(cmd, val string) (count int, fromStart bool, fromEndMinus bool, ok bool) {
	if val == "" {
		return 0, false, false, false
	}
	if strings.HasPrefix(val, "+") {
		n, err := strconv.Atoi(val[1:])
		if err != nil || n < 0 {
			return 0, false, false, false
		}
		return n, true, false, true
	}
	if strings.HasPrefix(val, "-") {
		n, err := strconv.Atoi(val[1:])
		if err != nil || n < 0 {
			return 0, false, false, false
		}
		return n, false, true, true
	}
	n, err := strconv.Atoi(val)
	if err != nil || n < 0 {
		return 0, false, false, false
	}
	return n, false, false, true
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func cmdHead(ctx context.Context, ec *ExecContext, args []string) int {
	n := 10
	dropLast := false
	var files []string
	parseFlags := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "head", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if arg == "-n" {
				if i+1 >= len(args) {
					writeErrf(ec, "head: option requires an argument -- 'n'\n")
					return 2
				}
				cnt, _, minus, ok := parseLineCountArg("head", args[i+1])
				if !ok {
					writeErrf(ec, "head: invalid number of lines: '%s'\n", args[i+1])
					return 2
				}
				n = cnt
				dropLast = minus
				i++
				continue
			}
			if strings.HasPrefix(arg, "-n") {
				val := arg[2:]
				cnt, _, minus, ok := parseLineCountArg("head", val)
				if !ok {
					writeErrf(ec, "head: invalid number of lines: '%s'\n", val)
					return 2
				}
				n = cnt
				dropLast = minus
				continue
			}
			if isAllDigits(arg[1:]) {
				cnt, _ := strconv.Atoi(arg[1:])
				n = cnt
				dropLast = false
				continue
			}
			return invalidOption(ec, "head", rune(arg[1]))
		}
		files = append(files, arg)
	}

	if len(files) == 0 {
		files = []string{"-"}
	}

	exitCode := 0
	multi := len(files) > 1
	printedAny := false
	for _, f := range files {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		data, err := readInputSource(ctx, ec, "head", f)
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "head: cannot open '%s' for reading: %s\n", f, formatVFSError(err))
			exitCode = 1
			continue
		}
		if multi {
			if printedAny {
				fmt.Fprintln(ec.Stdout)
			}
			label := f
			if f == "-" {
				label = "standard input"
			}
			fmt.Fprintf(ec.Stdout, "==> %s <==\n", label)
		}
		printedAny = true

		lines := splitLinesRaw(data)
		var limit int
		if dropLast {
			limit = len(lines) - n
			if limit < 0 {
				limit = 0
			}
		} else {
			limit = n
			if limit > len(lines) {
				limit = len(lines)
			}
		}
		for idx := 0; idx < limit; idx++ {
			if idx&1023 == 0 && ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			_, _ = ec.Stdout.Write(lines[idx])
		}
	}
	return exitCode
}

func cmdTail(ctx context.Context, ec *ExecContext, args []string) int {
	n := 10
	fromLine := false
	var files []string
	parseFlags := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "tail", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if arg == "-n" {
				if i+1 >= len(args) {
					writeErrf(ec, "tail: option requires an argument -- 'n'\n")
					return 2
				}
				cnt, plus, _, ok := parseLineCountArg("tail", args[i+1])
				if !ok {
					writeErrf(ec, "tail: invalid number of lines: '%s'\n", args[i+1])
					return 2
				}
				n = cnt
				fromLine = plus
				i++
				continue
			}
			if strings.HasPrefix(arg, "-n") {
				val := arg[2:]
				cnt, plus, _, ok := parseLineCountArg("tail", val)
				if !ok {
					writeErrf(ec, "tail: invalid number of lines: '%s'\n", val)
					return 2
				}
				n = cnt
				fromLine = plus
				continue
			}
			if isAllDigits(arg[1:]) {
				cnt, _ := strconv.Atoi(arg[1:])
				n = cnt
				fromLine = false
				continue
			}
			return invalidOption(ec, "tail", rune(arg[1]))
		}
		files = append(files, arg)
	}

	if len(files) == 0 {
		files = []string{"-"}
	}

	exitCode := 0
	multi := len(files) > 1
	printedAny := false
	for _, f := range files {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		data, err := readInputSource(ctx, ec, "tail", f)
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "tail: cannot open '%s' for reading: %s\n", f, formatVFSError(err))
			exitCode = 1
			continue
		}
		if multi {
			if printedAny {
				fmt.Fprintln(ec.Stdout)
			}
			label := f
			if f == "-" {
				label = "standard input"
			}
			fmt.Fprintf(ec.Stdout, "==> %s <==\n", label)
		}
		printedAny = true

		lines := splitLinesRaw(data)
		var start int
		if fromLine {
			if n <= 1 {
				start = 0
			} else {
				start = n - 1
			}
			if start > len(lines) {
				start = len(lines)
			}
		} else {
			start = len(lines) - n
			if start < 0 {
				start = 0
			}
		}
		for idx := start; idx < len(lines); idx++ {
			if (idx-start)&1023 == 0 && ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			_, _ = ec.Stdout.Write(lines[idx])
		}
	}
	return exitCode
}

type grepOpts struct {
	ignoreCase bool
	lineNumber bool
	invert     bool
	recursive  bool
	countOnly  bool
	extended   bool
}

func cmdGrep(ctx context.Context, ec *ExecContext, args []string) int {
	var opts grepOpts
	var patterns []string
	var files []string
	parseFlags := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "grep", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				ch := arg[j]
				switch ch {
				case 'i':
					opts.ignoreCase = true
				case 'n':
					opts.lineNumber = true
				case 'v':
					opts.invert = true
				case 'r', 'R':
					opts.recursive = true
				case 'c':
					opts.countOnly = true
				case 'E':
					opts.extended = true
				case 'e':
					if j+1 < len(arg) {
						patterns = append(patterns, arg[j+1:])
						j = len(arg) // consumed rest
					} else if i+1 < len(args) {
						patterns = append(patterns, args[i+1])
						i++
					} else {
						writeErrf(ec, "grep: option requires an argument -- 'e'\n")
						return 2
					}
				default:
					return invalidOption(ec, "grep", rune(ch))
				}
			}
			continue
		}
		if len(patterns) == 0 {
			patterns = append(patterns, arg)
		} else {
			files = append(files, arg)
		}
	}

	if len(patterns) == 0 {
		writeErrf(ec, "grep: usage: grep [OPTION]... PATTERNS [FILE]...\n")
		return 2
	}

	compiled := make([]*regexp.Regexp, 0, len(patterns))
	for _, p := range patterns {
		expr := p
		if !opts.extended {
			expr = breToERE(p)
		}
		if opts.ignoreCase {
			expr = "(?i)" + expr
		}
		re, err := regexp.Compile(expr)
		if err != nil {
			writeErrf(ec, "grep: invalid regular expression: %s\n", err)
			return 2
		}
		compiled = append(compiled, re)
	}

	matchesAny := func(line string) bool {
		matched := false
		for _, re := range compiled {
			if re.MatchString(line) {
				matched = true
				break
			}
		}
		if opts.invert {
			return !matched
		}
		return matched
	}

	if len(files) == 0 {
		if opts.recursive {
			files = []string{"."}
		} else {
			files = []string{"-"}
		}
	}

	if len(files) > 0 && files[0] != "-" && !requireFS(ec, "grep") {
		return 1
	}

	showFilename := len(files) > 1 || opts.recursive
	totalMatched := 0
	hadError := false

	for _, f := range files {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		if f == "-" {
			data, err := readInputSource(ctx, ec, "grep", "-")
			if err != nil {
				if ctx.Err() != nil {
					return ctxExitCode(ctx)
				}
				writeErrf(ec, "grep: %s\n", formatVFSError(err))
				hadError = true
				continue
			}
			m := grepBytes(ctx, ec, "(standard input)", data, showFilename, opts, matchesAny)
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			totalMatched += m
			continue
		}
		if !requireFS(ec, "grep") {
			return 1
		}
		resolved := resolvePath(ec.Cwd, f)
		if resolved == "" {
			writeErrf(ec, "grep: %s: %s\n", f, formatVFSError(vfs.ErrNotExist))
			hadError = true
			continue
		}
		m, fileErr := grepPath(ctx, ec, f, resolved, showFilename, opts, matchesAny)
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		totalMatched += m
		if fileErr {
			hadError = true
		}
	}

	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	if hadError {
		return 2
	}
	if totalMatched > 0 {
		return 0
	}
	return 1
}

func grepPath(ctx context.Context, ec *ExecContext, displayPath, resolvedPath string, showFilename bool, opts grepOpts, matchFn func(string) bool) (int, bool) {
	if ctx.Err() != nil {
		return 0, true
	}
	info, err := ec.FS.Stat(ctx, resolvedPath)
	if err != nil {
		if ctx.Err() != nil {
			return 0, true
		}
		writeErrf(ec, "grep: %s: %s\n", displayPath, formatVFSError(err))
		return 0, true
	}
	if info.Type == vfs.NodeDir {
		if !opts.recursive {
			writeErrf(ec, "grep: %s: %s\n", displayPath, formatVFSError(vfs.ErrIsDir))
			return 0, true
		}
		if !hasPerm(info, ec.UID, ec.GID, 4) {
			writeErrf(ec, "grep: %s: %s\n", displayPath, formatVFSError(vfs.ErrPermission))
			return 0, true
		}
		entries, err := ec.FS.ReadDir(ctx, resolvedPath)
		if err != nil {
			if ctx.Err() != nil {
				return 0, true
			}
			writeErrf(ec, "grep: %s: %s\n", displayPath, formatVFSError(err))
			return 0, true
		}
		sort.Slice(entries, func(i, j int) bool {
			return entries[i].Name < entries[j].Name
		})
		total := 0
		hadErr := false
		for _, e := range entries {
			if ctx.Err() != nil {
				return total, true
			}
			if e.Name == "." || e.Name == ".." || e.Type == vfs.NodeSymlink {
				continue
			}
			childDisplay := joinDisplayPath(displayPath, e.Name)
			childResolved := path.Join(resolvedPath, e.Name)
			m, fErr := grepPath(ctx, ec, childDisplay, childResolved, true, opts, matchFn)
			total += m
			if fErr {
				hadErr = true
			}
			if ctx.Err() != nil {
				return total, true
			}
		}
		return total, hadErr
	}

	if !hasPerm(info, ec.UID, ec.GID, 4) {
		writeErrf(ec, "grep: %s: %s\n", displayPath, formatVFSError(vfs.ErrPermission))
		return 0, true
	}
	rc, err := ec.FS.Open(ctx, resolvedPath, openReadOnly, 0)
	if err != nil {
		if ctx.Err() != nil {
			return 0, true
		}
		writeErrf(ec, "grep: %s: %s\n", displayPath, formatVFSError(err))
		return 0, true
	}
	defer rc.Close()
	data, err := readAllContext(ctx, rc)
	if err != nil {
		if ctx.Err() != nil {
			return 0, true
		}
		writeErrf(ec, "grep: %s: %s\n", displayPath, formatVFSError(err))
		return 0, true
	}
	return grepBytes(ctx, ec, displayPath, data, showFilename, opts, matchFn), false
}

func grepBytes(ctx context.Context, ec *ExecContext, label string, data []byte, showFilename bool, opts grepOpts, matchFn func(string) bool) int {
	lines := splitLines(data)
	count := 0
	for idx, line := range lines {
		if idx&255 == 0 && ctx.Err() != nil {
			return count
		}
		if matchFn(line) {
			count++
			if !opts.countOnly {
				var prefix strings.Builder
				if showFilename {
					prefix.WriteString(label)
					prefix.WriteByte(':')
				}
				if opts.lineNumber {
					prefix.WriteString(strconv.Itoa(idx + 1))
					prefix.WriteByte(':')
				}
				fmt.Fprintf(ec.Stdout, "%s%s\n", prefix.String(), line)
			}
		}
	}
	if opts.countOnly {
		if showFilename {
			fmt.Fprintf(ec.Stdout, "%s:%d\n", label, count)
		} else {
			fmt.Fprintf(ec.Stdout, "%d\n", count)
		}
	}
	return count
}

// breToERE converts POSIX Basic Regular Expression syntax into Go RE2 (ERE) syntax.
func breToERE(pat string) string {
	var b strings.Builder
	inClass := false
	for i := 0; i < len(pat); i++ {
		c := pat[i]
		if inClass {
			b.WriteByte(c)
			if c == '\\' && i+1 < len(pat) {
				i++
				b.WriteByte(pat[i])
			} else if c == ']' {
				inClass = false
			}
			continue
		}
		if c == '[' {
			inClass = true
			b.WriteByte(c)
			if i+1 < len(pat) && pat[i+1] == '^' {
				i++
				b.WriteByte('^')
			}
			if i+1 < len(pat) && pat[i+1] == ']' {
				i++
				b.WriteByte(']')
			}
			continue
		}
		if c == '\\' && i+1 < len(pat) {
			next := pat[i+1]
			switch next {
			case '(', ')', '+', '?', '|', '{', '}':
				b.WriteByte(next)
				i++
				continue
			default:
				b.WriteByte('\\')
				b.WriteByte(next)
				i++
				continue
			}
		}
		switch c {
		case '(', ')', '+', '?', '|', '{', '}':
			b.WriteByte('\\')
			b.WriteByte(c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func cmdSort(ctx context.Context, ec *ExecContext, args []string) int {
	reverse := false
	numeric := false
	unique := false
	var files []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "sort", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'r':
					reverse = true
				case 'n':
					numeric = true
				case 'u':
					unique = true
				default:
					return invalidOption(ec, "sort", ch)
				}
			}
			continue
		}
		files = append(files, arg)
	}

	data, code := readAllInputs(ctx, ec, "sort", files)
	if code != 0 {
		return code
	}
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	lines := splitLines(data)
	if len(lines) == 0 {
		return 0
	}

	type sortEntry struct {
		line string
		num  float64
	}
	entries := make([]sortEntry, len(lines))
	for i, l := range lines {
		if i&1023 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		var val float64
		if numeric {
			val = parseLeadingFloat(l)
		}
		entries[i] = sortEntry{line: l, num: val}
	}

	sort.SliceStable(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		var less bool
		if numeric {
			if a.num != b.num {
				less = a.num < b.num
			} else {
				less = a.line < b.line
			}
		} else {
			less = a.line < b.line
		}
		if reverse {
			if numeric && a.num == b.num && a.line == b.line {
				return false
			}
			if !numeric && a.line == b.line {
				return false
			}
			return !less
		}
		return less
	})

	for i, e := range entries {
		if i&1023 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		if unique && i > 0 {
			prev := entries[i-1]
			if numeric {
				if e.num == prev.num {
					continue
				}
			} else if e.line == prev.line {
				continue
			}
		}
		fmt.Fprintln(ec.Stdout, e.line)
	}
	return 0
}

func parseLeadingFloat(s string) float64 {
	s = strings.TrimLeft(s, " \t")
	if s == "" {
		return 0
	}
	i := 0
	if s[i] == '+' || s[i] == '-' {
		i++
	}
	hasDigit := false
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		hasDigit = true
		i++
	}
	if i < len(s) && s[i] == '.' {
		i++
		for i < len(s) && s[i] >= '0' && s[i] <= '9' {
			hasDigit = true
			i++
		}
	}
	if !hasDigit {
		return 0
	}
	v, err := strconv.ParseFloat(s[:i], 64)
	if err != nil {
		return 0
	}
	return v
}

func cmdUniq(ctx context.Context, ec *ExecContext, args []string) int {
	showCount := false
	onlyDups := false
	onlyUnique := false
	var files []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "uniq", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'c':
					showCount = true
				case 'd':
					onlyDups = true
				case 'u':
					onlyUnique = true
				default:
					return invalidOption(ec, "uniq", ch)
				}
			}
			continue
		}
		files = append(files, arg)
	}

	if len(files) > 1 {
		writeErrf(ec, "uniq: extra operand '%s'\n", files[1])
		return 2
	}

	src := "-"
	if len(files) == 1 {
		src = files[0]
	}
	data, err := readInputSource(ctx, ec, "uniq", src)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "uniq: %s: %s\n", src, formatVFSError(err))
		return 1
	}

	lines := splitLines(data)
	if len(lines) == 0 {
		return 0
	}

	emit := func(line string, count int) {
		if onlyDups && onlyUnique {
			return
		}
		if onlyDups && count < 2 {
			return
		}
		if onlyUnique && count != 1 {
			return
		}
		if showCount {
			fmt.Fprintf(ec.Stdout, "%7d %s\n", count, line)
		} else {
			fmt.Fprintln(ec.Stdout, line)
		}
	}

	cur := lines[0]
	count := 1
	for i := 1; i < len(lines); i++ {
		if i&1023 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		if lines[i] == cur {
			count++
		} else {
			emit(cur, count)
			cur = lines[i]
			count = 1
		}
	}
	emit(cur, count)
	return 0
}

type fieldRange struct {
	start int // 1-based inclusive
	end   int // 0 means unbounded
}

func cmdCut(ctx context.Context, ec *ExecContext, args []string) int {
	delim := "\t"
	fieldSpec := ""
	suppressNoDelim := false
	var files []string
	parseFlags := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "cut", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				ch := arg[j]
				switch ch {
				case 'd':
					if j+1 < len(arg) {
						delim = arg[j+1:]
						j = len(arg)
					} else if i+1 < len(args) {
						delim = args[i+1]
						i++
					} else {
						writeErrf(ec, "cut: option requires an argument -- 'd'\n")
						return 2
					}
				case 'f':
					if j+1 < len(arg) {
						fieldSpec = arg[j+1:]
						j = len(arg)
					} else if i+1 < len(args) {
						fieldSpec = args[i+1]
						i++
					} else {
						writeErrf(ec, "cut: option requires an argument -- 'f'\n")
						return 2
					}
				case 's':
					suppressNoDelim = true
				default:
					return invalidOption(ec, "cut", rune(ch))
				}
			}
			continue
		}
		files = append(files, arg)
	}

	if fieldSpec == "" {
		writeErrf(ec, "cut: you must specify a list of fields\n")
		return 2
	}
	if len([]rune(delim)) != 1 {
		writeErrf(ec, "cut: the delimiter must be a single character\n")
		return 2
	}
	ranges, err := parseFieldRanges(fieldSpec)
	if err != nil {
		writeErrf(ec, "cut: invalid field value '%s'\n", fieldSpec)
		return 2
	}

	if len(files) == 0 {
		files = []string{"-"}
	}

	exitCode := 0
	for _, f := range files {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		data, err := readInputSource(ctx, ec, "cut", f)
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "cut: %s: %s\n", f, formatVFSError(err))
			exitCode = 1
			continue
		}
		for idx, line := range splitLines(data) {
			if idx&1023 == 0 && ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			if !strings.Contains(line, delim) {
				if !suppressNoDelim {
					fmt.Fprintln(ec.Stdout, line)
				}
				continue
			}
			parts := strings.Split(line, delim)
			var out []string
			for pIdx, part := range parts {
				if isFieldSelected(pIdx+1, ranges) {
					out = append(out, part)
				}
			}
			fmt.Fprintln(ec.Stdout, strings.Join(out, delim))
		}
	}
	return exitCode
}

func parseFieldRanges(spec string) ([]fieldRange, error) {
	if spec == "" {
		return nil, vfs.ErrInvalid
	}
	tokens := strings.Split(spec, ",")
	ranges := make([]fieldRange, 0, len(tokens))
	for _, tok := range tokens {
		if tok == "" {
			return nil, vfs.ErrInvalid
		}
		if strings.Contains(tok, "-") {
			parts := strings.SplitN(tok, "-", 2)
			start := 1
			end := 0
			if parts[0] != "" {
				v, err := strconv.Atoi(parts[0])
				if err != nil || v < 1 {
					return nil, vfs.ErrInvalid
				}
				start = v
			}
			if parts[1] != "" {
				v, err := strconv.Atoi(parts[1])
				if err != nil || v < 1 {
					return nil, vfs.ErrInvalid
				}
				end = v
			}
			if parts[0] == "" && parts[1] == "" {
				return nil, vfs.ErrInvalid
			}
			if end != 0 && end < start {
				return nil, vfs.ErrInvalid
			}
			ranges = append(ranges, fieldRange{start: start, end: end})
		} else {
			v, err := strconv.Atoi(tok)
			if err != nil || v < 1 {
				return nil, vfs.ErrInvalid
			}
			ranges = append(ranges, fieldRange{start: v, end: v})
		}
	}
	return ranges, nil
}

func isFieldSelected(oneBased int, ranges []fieldRange) bool {
	for _, r := range ranges {
		if oneBased >= r.start && (r.end == 0 || oneBased <= r.end) {
			return true
		}
	}
	return false
}

func cmdWc(ctx context.Context, ec *ExecContext, args []string) int {
	showLines := false
	showWords := false
	showBytes := false
	var files []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "wc", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'l':
					showLines = true
				case 'w':
					showWords = true
				case 'c':
					showBytes = true
				default:
					return invalidOption(ec, "wc", ch)
				}
			}
			continue
		}
		files = append(files, arg)
	}

	if !showLines && !showWords && !showBytes {
		showLines = true
		showWords = true
		showBytes = true
	}

	numCols := 0
	if showLines {
		numCols++
	}
	if showWords {
		numCols++
	}
	if showBytes {
		numCols++
	}

	printCounts := func(l, w, c int, label string) {
		var cols []string
		if numCols == 1 && label == "" {
			if showLines {
				fmt.Fprintf(ec.Stdout, "%d\n", l)
			} else if showWords {
				fmt.Fprintf(ec.Stdout, "%d\n", w)
			} else {
				fmt.Fprintf(ec.Stdout, "%d\n", c)
			}
			return
		}
		if showLines {
			cols = append(cols, fmt.Sprintf("%7d", l))
		}
		if showWords {
			cols = append(cols, fmt.Sprintf("%7d", w))
		}
		if showBytes {
			cols = append(cols, fmt.Sprintf("%7d", c))
		}
		if label != "" {
			fmt.Fprintf(ec.Stdout, "%s %s\n", strings.Join(cols, " "), label)
		} else {
			fmt.Fprintf(ec.Stdout, "%s\n", strings.Join(cols, " "))
		}
	}

	if len(files) == 0 {
		data, err := readInputSource(ctx, ec, "wc", "-")
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "wc: %s\n", formatVFSError(err))
			return 1
		}
		l := bytes.Count(data, []byte{'\n'})
		w := len(bytes.Fields(data))
		c := len(data)
		printCounts(l, w, c, "")
		return 0
	}

	exitCode := 0
	var totalL, totalW, totalC int
	for _, f := range files {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		data, err := readInputSource(ctx, ec, "wc", f)
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "wc: %s: %s\n", f, formatVFSError(err))
			exitCode = 1
			continue
		}
		l := bytes.Count(data, []byte{'\n'})
		w := len(bytes.Fields(data))
		c := len(data)
		totalL += l
		totalW += w
		totalC += c
		printCounts(l, w, c, f)
	}
	if len(files) > 1 {
		printCounts(totalL, totalW, totalC, "total")
	}
	return exitCode
}
