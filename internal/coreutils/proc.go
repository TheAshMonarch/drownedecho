package coreutils

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/theashmonarch/echoes-of-the-drowned/internal/vfs"
)

func cmdPs(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	bsdAux := false
	fullEF := false
	hasE := false
	hasF := false
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && (arg == "aux" || arg == "-aux") {
			bsdAux = true
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "ps", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'e':
					hasE = true
				case 'f':
					hasF = true
				case 'a', 'u', 'x':
					bsdAux = true
				default:
					return invalidOption(ec, "ps", ch)
				}
			}
			continue
		}
		writeErrf(ec, "ps: unsupported argument '%s'\n", arg)
		return 2
	}
	if hasE && hasF {
		fullEF = true
	} else if hasE || hasF {
		fullEF = true
	}

	if ec.Procs == nil {
		writeErrf(ec, "ps: process manager unavailable\n")
		return 1
	}
	procs, err := ec.Procs.List(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "ps: %s\n", formatVFSError(err))
		return 1
	}
	idDB := loadIdentityDB(ctx, ec)
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	sort.Slice(procs, func(i, j int) bool {
		return procs[i].PID < procs[j].PID
	})

	if bsdAux {
		fmt.Fprintln(ec.Stdout, "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND")
		for idx, p := range procs {
			if idx&255 == 0 && ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			user := p.User
			if user == "" {
				user = idDB.userName(ec, p.UID)
			}
			tty := p.TTY
			if tty == "" {
				tty = "?"
			}
			state := p.State
			if state == "" {
				state = "S"
			}
			startStr := "00:00"
			if !p.Start.IsZero() {
				startStr = p.Start.UTC().Format("15:04")
			}
			fmt.Fprintf(ec.Stdout, "%-10s %5d  0.0  0.0      0     0 %-8s %-4s %-5s   0:00 %s\n",
				user, p.PID, tty, state, startStr, p.Command)
		}
		return 0
	}

	if fullEF {
		fmt.Fprintln(ec.Stdout, "UID          PID    PPID  C STIME TTY          TIME CMD")
		for idx, p := range procs {
			if idx&255 == 0 && ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			user := p.User
			if user == "" {
				user = idDB.userName(ec, p.UID)
			}
			tty := p.TTY
			if tty == "" {
				tty = "?"
			}
			stime := "00:00"
			if !p.Start.IsZero() {
				stime = p.Start.UTC().Format("15:04")
			}
			fmt.Fprintf(ec.Stdout, "%-10s %5d %7d  0 %-5s %-8s 00:00:00 %s\n",
				user, p.PID, p.PPID, stime, tty, p.Command)
		}
		return 0
	}

	fmt.Fprintln(ec.Stdout, "  PID TTY          TIME CMD")
	for idx, p := range procs {
		if idx&255 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		tty := p.TTY
		if tty == "" {
			tty = "?"
		}
		fmt.Fprintf(ec.Stdout, "%5d %-8s 00:00:00 %s\n", p.PID, tty, p.Command)
	}
	return 0
}

var signalTable = map[string]int{
	"HUP":  1,
	"INT":  2,
	"QUIT": 3,
	"ILL":  4,
	"TRAP": 5,
	"ABRT": 6,
	"BUS":  7,
	"FPE":  8,
	"KILL": 9,
	"USR1": 10,
	"SEGV": 11,
	"USR2": 12,
	"PIPE": 13,
	"ALRM": 14,
	"TERM": 15,
	"CHLD": 17,
	"CONT": 18,
	"STOP": 19,
	"TSTP": 20,
}

func parseSignalSpec(spec string) (int, bool) {
	if spec == "" {
		return 0, false
	}
	if n, err := strconv.Atoi(spec); err == nil && n >= 0 {
		return n, true
	}
	upper := strings.ToUpper(spec)
	upper = strings.TrimPrefix(upper, "SIG")
	if sig, ok := signalTable[upper]; ok {
		return sig, true
	}
	return 0, false
}

func cmdKill(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	sig := 15 // SIGTERM default
	var pidArgs []string
	parseFlags := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && arg == "-l" {
			fmt.Fprintln(ec.Stdout, "1) SIGHUP  2) SIGINT  3) SIGQUIT  9) SIGKILL  15) SIGTERM  18) SIGCONT  19) SIGSTOP")
			return 0
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "kill", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if arg == "-s" {
				if i+1 >= len(args) {
					writeErrf(ec, "kill: option requires an argument -- 's'\n")
					return 2
				}
				parsed, ok := parseSignalSpec(args[i+1])
				if !ok {
					writeErrf(ec, "kill: %s: invalid signal specification\n", args[i+1])
					return 2
				}
				sig = parsed
				i++
				continue
			}
			if strings.HasPrefix(arg, "-s") {
				spec := arg[2:]
				parsed, ok := parseSignalSpec(spec)
				if !ok {
					writeErrf(ec, "kill: %s: invalid signal specification\n", spec)
					return 2
				}
				sig = parsed
				continue
			}
			parsed, ok := parseSignalSpec(arg[1:])
			if !ok {
				writeErrf(ec, "kill: %s: invalid signal specification\n", arg[1:])
				return 2
			}
			sig = parsed
			continue
		}
		pidArgs = append(pidArgs, arg)
	}

	if len(pidArgs) == 0 {
		writeErrf(ec, "kill: usage: kill [-s sigspec | -signum | -sigspec] pid ...\n")
		return 2
	}

	if ec.Procs == nil {
		writeErrf(ec, "kill: process manager unavailable\n")
		return 1
	}

	exitCode := 0
	for _, pArg := range pidArgs {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		pid, err := strconv.Atoi(pArg)
		if err != nil {
			writeErrf(ec, "kill: (%s) - No such process\n", pArg)
			exitCode = 1
			continue
		}
		if err := ec.Procs.Kill(ctx, pid, sig); err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			switch {
			case errors.Is(err, vfs.ErrNotExist):
				writeErrf(ec, "kill: (%d) - No such process\n", pid)
			case errors.Is(err, vfs.ErrPermission):
				writeErrf(ec, "kill: (%d) - Operation not permitted\n", pid)
			default:
				writeErrf(ec, "kill: (%d) - %s\n", pid, formatVFSError(err))
			}
			exitCode = 1
		}
	}
	return exitCode
}

func cmdEnv(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	parseFlags := true
	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "env", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			return invalidOption(ec, "env", rune(arg[1]))
		}
		writeErrf(ec, "env: '%s': No such file or directory\n", arg)
		return 1
	}
	if len(ec.Env) == 0 {
		return 0
	}
	keys := make([]string, 0, len(ec.Env))
	for k := range ec.Env {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for idx, k := range keys {
		if idx&255 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		fmt.Fprintf(ec.Stdout, "%s=%s\n", k, ec.Env[k])
	}
	return 0
}

func cmdID(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	onlyUID := false
	onlyGID := false
	onlyGroups := false
	onlyName := false
	var targets []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "id", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'u':
					onlyUID = true
				case 'g':
					onlyGID = true
				case 'G':
					onlyGroups = true
				case 'n':
					onlyName = true
				default:
					return invalidOption(ec, "id", ch)
				}
			}
			continue
		}
		targets = append(targets, arg)
	}

	modeCount := 0
	if onlyUID {
		modeCount++
	}
	if onlyGID {
		modeCount++
	}
	if onlyGroups {
		modeCount++
	}
	if modeCount > 1 {
		writeErrf(ec, "id: cannot print \"only\" of more than one choice\n")
		return 2
	}
	if onlyName && modeCount == 0 {
		writeErrf(ec, "id: cannot print only names or real IDs in default format\n")
		return 2
	}
	if len(targets) > 1 {
		writeErrf(ec, "id: extra operand '%s'\n", targets[1])
		return 2
	}

	idDB := loadIdentityDB(ctx, ec)
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}

	uid := ec.UID
	gid := ec.GID
	uname := idDB.userName(ec, uid)
	gname := idDB.groupName(ec, gid)

	if len(targets) == 1 {
		target := targets[0]
		if targetUID, ok := idDB.uidByName[target]; ok {
			uid = targetUID
			uname = target
			gid = idDB.primaryGIDByName[target]
			gname = idDB.groupName(ec, gid)
		} else if target != uname {
			writeErrf(ec, "id: '%s': no such user\n", target)
			return 1
		}
	}

	if onlyUID {
		if onlyName {
			fmt.Fprintln(ec.Stdout, uname)
		} else {
			fmt.Fprintln(ec.Stdout, uid)
		}
		return 0
	}
	if onlyGID {
		if onlyName {
			fmt.Fprintln(ec.Stdout, gname)
		} else {
			fmt.Fprintln(ec.Stdout, gid)
		}
		return 0
	}

	groups := idDB.groupsForUser(ec, uname, gid)
	if onlyGroups {
		parts := make([]string, len(groups))
		for i, g := range groups {
			if onlyName {
				parts[i] = g.name
			} else {
				parts[i] = strconv.FormatUint(uint64(g.gid), 10)
			}
		}
		fmt.Fprintln(ec.Stdout, strings.Join(parts, " "))
		return 0
	}

	groupParts := make([]string, len(groups))
	for i, g := range groups {
		groupParts[i] = fmt.Sprintf("%d(%s)", g.gid, g.name)
	}
	fmt.Fprintf(ec.Stdout, "uid=%d(%s) gid=%d(%s) groups=%s\n",
		uid, uname, gid, gname, strings.Join(groupParts, ","))
	return 0
}

func cmdWhoami(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	parseFlags := true
	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "whoami", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			return invalidOption(ec, "whoami", rune(arg[1]))
		}
		writeErrf(ec, "whoami: extra operand '%s'\n", arg)
		return 2
	}
	idDB := loadIdentityDB(ctx, ec)
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	fmt.Fprintln(ec.Stdout, idDB.userName(ec, ec.UID))
	return 0
}

func cmdDate(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	utc := false
	formatStr := ""
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "date", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'u':
					utc = true
				default:
					return invalidOption(ec, "date", ch)
				}
			}
			continue
		}
		if strings.HasPrefix(arg, "+") {
			if formatStr != "" {
				writeErrf(ec, "date: extra operand '%s'\n", arg)
				return 2
			}
			formatStr = arg[1:]
			continue
		}
		writeErrf(ec, "date: extra operand '%s'\n", arg)
		return 2
	}

	now := ec.Now()
	if utc {
		now = now.UTC()
	}

	if formatStr == "" {
		fmt.Fprintln(ec.Stdout, now.Format("Mon Jan _2 15:04:05 MST 2006"))
		return 0
	}
	fmt.Fprintln(ec.Stdout, formatStrftime(now, formatStr))
	return 0
}

func formatStrftime(t time.Time, spec string) string {
	var b strings.Builder
	for i := 0; i < len(spec); i++ {
		if spec[i] != '%' || i+1 >= len(spec) {
			b.WriteByte(spec[i])
			continue
		}
		i++
		switch spec[i] {
		case '%':
			b.WriteByte('%')
		case 'Y':
			b.WriteString(t.Format("2006"))
		case 'y':
			b.WriteString(t.Format("06"))
		case 'm':
			b.WriteString(t.Format("01"))
		case 'd':
			b.WriteString(t.Format("02"))
		case 'e':
			b.WriteString(t.Format("_2"))
		case 'H':
			b.WriteString(t.Format("15"))
		case 'M':
			b.WriteString(t.Format("04"))
		case 'S':
			b.WriteString(t.Format("05"))
		case 'Z':
			b.WriteString(t.Format("MST"))
		case 'z':
			b.WriteString(t.Format("-0700"))
		case 'F':
			b.WriteString(t.Format("2006-01-02"))
		case 'T':
			b.WriteString(t.Format("15:04:05"))
		case 'a':
			b.WriteString(t.Format("Mon"))
		case 'A':
			b.WriteString(t.Format("Monday"))
		case 'b', 'h':
			b.WriteString(t.Format("Jan"))
		case 'B':
			b.WriteString(t.Format("January"))
		case 's':
			b.WriteString(strconv.FormatInt(t.Unix(), 10))
		case 'n':
			b.WriteByte('\n')
		case 't':
			b.WriteByte('\t')
		default:
			b.WriteByte('%')
			b.WriteByte(spec[i])
		}
	}
	return b.String()
}

func cmdHistory(ctx context.Context, ec *ExecContext, args []string) int {
	if ctx.Err() != nil {
		return ctxExitCode(ctx)
	}
	limit := -1
	parseFlags := true
	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "history", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			return invalidOption(ec, "history", rune(arg[1]))
		}
		if limit >= 0 {
			writeErrf(ec, "history: too many arguments\n")
			return 2
		}
		n, err := strconv.Atoi(arg)
		if err != nil || n < 0 {
			writeErrf(ec, "history: %s: numeric argument required\n", arg)
			return 2
		}
		limit = n
	}

	start := 0
	if limit >= 0 && limit < len(ec.History) {
		start = len(ec.History) - limit
	}
	for i := start; i < len(ec.History); i++ {
		if (i-start)&1023 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		fmt.Fprintf(ec.Stdout, "%5d  %s\n", i+1, ec.History[i])
	}
	return 0
}
