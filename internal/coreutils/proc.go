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
	bsdAux := false
	fullEF := false
	hasE := false
	hasF := false

	for _, arg := range args {
		if arg == "aux" || arg == "-aux" {
			bsdAux = true
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'e':
					hasE = true
				case 'f':
					hasF = true
				case 'a', 'u', 'x':
					bsdAux = true
				default:
					writeErrf(ec, "ps: invalid option -- '%c'\n", ch)
					return 2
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
		writeErrf(ec, "ps: %s\n", formatVFSError(err))
		return 1
	}
	sort.Slice(procs, func(i, j int) bool {
		return procs[i].PID < procs[j].PID
	})

	if bsdAux {
		fmt.Fprintln(ec.Stdout, "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND")
		for _, p := range procs {
			user := p.User
			if user == "" {
				user = effectiveUserName(ec, p.UID)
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
		for _, p := range procs {
			user := p.User
			if user == "" {
				user = effectiveUserName(ec, p.UID)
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
	for _, p := range procs {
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
	"ABRT": 6,
	"KILL": 9,
	"USR1": 10,
	"SEGV": 11,
	"USR2": 12,
	"PIPE": 13,
	"ALRM": 14,
	"TERM": 15,
	"CONT": 18,
	"STOP": 19,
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
		pid, err := strconv.Atoi(pArg)
		if err != nil {
			writeErrf(ec, "kill: (%s) - No such process\n", pArg)
			exitCode = 1
			continue
		}
		if err := ec.Procs.Kill(ctx, pid, sig); err != nil {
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

func cmdEnv(_ context.Context, ec *ExecContext, args []string) int {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			writeErrf(ec, "env: invalid option -- '%c'\n", arg[1])
			return 2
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
	for _, k := range keys {
		fmt.Fprintf(ec.Stdout, "%s=%s\n", k, ec.Env[k])
	}
	return 0
}

func cmdID(_ context.Context, ec *ExecContext, args []string) int {
	onlyUID := false
	onlyGID := false
	onlyName := false
	var targets []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'u':
					onlyUID = true
				case 'g':
					onlyGID = true
				case 'n':
					onlyName = true
				default:
					writeErrf(ec, "id: invalid option -- '%c'\n", ch)
					return 2
				}
			}
			continue
		}
		targets = append(targets, arg)
	}

	if onlyUID && onlyGID {
		writeErrf(ec, "id: cannot print \"only\" of more than one choice\n")
		return 2
	}
	if onlyName && !onlyUID && !onlyGID {
		writeErrf(ec, "id: cannot print only names or real IDs in default format\n")
		return 2
	}

	uname := effectiveUserName(ec, ec.UID)
	gname := effectiveGroupName(ec, ec.GID)
	if len(targets) > 1 {
		writeErrf(ec, "id: extra operand '%s'\n", targets[1])
		return 2
	}
	if len(targets) == 1 && targets[0] != uname {
		writeErrf(ec, "id: '%s': no such user\n", targets[0])
		return 1
	}

	if onlyUID {
		if onlyName {
			fmt.Fprintln(ec.Stdout, uname)
		} else {
			fmt.Fprintln(ec.Stdout, ec.UID)
		}
		return 0
	}
	if onlyGID {
		if onlyName {
			fmt.Fprintln(ec.Stdout, gname)
		} else {
			fmt.Fprintln(ec.Stdout, ec.GID)
		}
		return 0
	}

	fmt.Fprintf(ec.Stdout, "uid=%d(%s) gid=%d(%s) groups=%d(%s)\n",
		ec.UID, uname, ec.GID, gname, ec.GID, gname)
	return 0
}

func cmdWhoami(_ context.Context, ec *ExecContext, args []string) int {
	for _, arg := range args {
		if arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			writeErrf(ec, "whoami: invalid option -- '%c'\n", arg[1])
			return 2
		}
		writeErrf(ec, "whoami: extra operand '%s'\n", arg)
		return 2
	}
	fmt.Fprintln(ec.Stdout, effectiveUserName(ec, ec.UID))
	return 0
}

func cmdDate(_ context.Context, ec *ExecContext, args []string) int {
	utc := false
	formatStr := ""
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'u':
					utc = true
				default:
					writeErrf(ec, "date: invalid option -- '%c'\n", ch)
					return 2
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

func cmdHistory(_ context.Context, ec *ExecContext, args []string) int {
	limit := -1
	for _, arg := range args {
		if arg == "--" {
			continue
		}
		if strings.HasPrefix(arg, "-") && len(arg) > 1 {
			writeErrf(ec, "history: invalid option -- '%c'\n", arg[1])
			return 2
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
		fmt.Fprintf(ec.Stdout, "%5d  %s\n", i+1, ec.History[i])
	}
	return 0
}
