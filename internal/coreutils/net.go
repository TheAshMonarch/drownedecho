package coreutils

import (
	"context"
	"fmt"
	"strings"
)

func writeOutf(ec *ExecContext, format string, args ...any) {
	_, _ = fmt.Fprintf(ec.Stdout, format, args...)
}

type netOptions struct{ tcp, udp, typeSet, listen, all, process bool }

func parseNetOptions(ec *ExecContext, cmd string, args []string) (netOptions, int) {
	o := netOptions{}
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			if i+1 < len(args) {
				writeErrf(ec, "%s: unexpected argument '%s'\n", cmd, args[i+1])
				return o, 2
			}
			break
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			writeErrf(ec, "%s: unexpected argument '%s'\n", cmd, arg)
			return o, 2
		}
		if strings.HasPrefix(arg, "--") {
			return o, unrecognizedOption(ec, cmd, arg)
		}
		for _, ch := range arg[1:] {
			switch ch {
			case 't':
				o.tcp, o.typeSet = true, true
			case 'u':
				o.udp, o.typeSet = true, true
			case 'l':
				o.listen = true
			case 'a':
				o.all = true
			case 'n':
			case 'p':
				o.process = true
			default:
				return o, invalidOption(ec, cmd, ch)
			}
		}
	}
	if !o.typeSet {
		o.tcp, o.udp = true, true
	}
	return o, 0
}

func listNetSockets(ctx context.Context, ec *ExecContext) ([]Socket, int) {
	if ctx.Err() != nil {
		return nil, ctxExitCode(ctx)
	}
	if ec.Sockets == nil {
		return []Socket{}, 0
	}
	s, err := ec.Sockets.ListSockets(ctx)
	if ctx.Err() != nil {
		return nil, ctxExitCode(ctx)
	}
	if err != nil {
		writeErrf(ec, "network: %s\n", err)
		return nil, 1
	}
	return s, 0
}

func selectedSockets(sockets []Socket, o netOptions) []Socket {
	out := make([]Socket, 0, len(sockets))
	for _, s := range sockets {
		p := strings.ToLower(s.Proto)
		if (strings.HasPrefix(p, "tcp") && !o.tcp) || (strings.HasPrefix(p, "udp") && !o.udp) || (!strings.HasPrefix(p, "tcp") && !strings.HasPrefix(p, "udp")) {
			continue
		}
		if o.listen && !o.all && s.State != "LISTEN" {
			continue
		}
		out = append(out, s)
	}
	return out
}

func formatPeerAddr(s Socket) string {
	if strings.TrimSpace(s.RemoteAddr) != "" {
		return s.RemoteAddr
	}
	if strings.HasPrefix(s.LocalAddr, "[") || strings.Contains(s.LocalAddr, "::") {
		return "[::]:*"
	}
	return "0.0.0.0:*"
}

func cmdSs(ctx context.Context, ec *ExecContext, args []string) int {
	o, code := parseNetOptions(ec, "ss", args)
	if code != 0 {
		return code
	}
	sockets, code := listNetSockets(ctx, ec)
	if code != 0 {
		return code
	}
	if o.process {
		writeOutf(ec, "%-6s %-11s %-24s %-24s %s\n", "Netid", "State", "Local Address:Port", "Peer Address:Port", "Process")
	} else {
		writeOutf(ec, "%-6s %-11s %-24s %s\n", "Netid", "State", "Local Address:Port", "Peer Address:Port")
	}
	for _, s := range selectedSockets(sockets, o) {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		peer := formatPeerAddr(s)
		if o.process && (s.PID > 0 || s.Program != "") {
			writeOutf(ec, "%-6s %-11s %-24s %-24s users:((\"%s\",pid=%d))\n", strings.ToLower(s.Proto), s.State, s.LocalAddr, peer, s.Program, s.PID)
		} else {
			writeOutf(ec, "%-6s %-11s %-24s %s\n", strings.ToLower(s.Proto), s.State, s.LocalAddr, peer)
		}
	}
	return 0
}

func cmdNetstat(ctx context.Context, ec *ExecContext, args []string) int {
	o, code := parseNetOptions(ec, "netstat", args)
	if code != 0 {
		return code
	}
	sockets, code := listNetSockets(ctx, ec)
	if code != 0 {
		return code
	}
	if o.process {
		writeOutf(ec, "Proto Local Address           Foreign Address         State       PID/Program name\n")
	} else {
		writeOutf(ec, "Proto Local Address           Foreign Address         State\n")
	}
	for _, s := range selectedSockets(sockets, o) {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		peer := formatPeerAddr(s)
		if o.process {
			procCol := "-"
			if s.PID > 0 || s.Program != "" {
				procCol = fmt.Sprintf("%d/%s", s.PID, s.Program)
			}
			writeOutf(ec, "%-5s %-23s %-23s %-11s %s\n", strings.ToLower(s.Proto), s.LocalAddr, peer, s.State, procCol)
		} else {
			writeOutf(ec, "%-5s %-23s %-23s %s\n", strings.ToLower(s.Proto), s.LocalAddr, peer, s.State)
		}
	}
	return 0
}
