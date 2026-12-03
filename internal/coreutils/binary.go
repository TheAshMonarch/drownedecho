package coreutils

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

func cmdStrings(ctx context.Context, ec *ExecContext, args []string) int {
	minLen := 4
	var files []string
	parseFlags := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "strings", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			if arg == "-n" {
				if i+1 >= len(args) {
					writeErrf(ec, "strings: option requires an argument -- 'n'\n")
					return 2
				}
				v, err := strconv.Atoi(args[i+1])
				if err != nil || v < 1 {
					writeErrf(ec, "strings: invalid minimum string length %s\n", args[i+1])
					return 2
				}
				minLen = v
				i++
				continue
			}
			if strings.HasPrefix(arg, "-n") {
				v, err := strconv.Atoi(arg[2:])
				if err != nil || v < 1 {
					writeErrf(ec, "strings: invalid minimum string length %s\n", arg[2:])
					return 2
				}
				minLen = v
				continue
			}
			if isAllDigits(arg[1:]) {
				v, err := strconv.Atoi(arg[1:])
				if err != nil || v < 1 {
					writeErrf(ec, "strings: invalid minimum string length %s\n", arg[1:])
					return 2
				}
				minLen = v
				continue
			}
			return invalidOption(ec, "strings", rune(arg[1]))
		}
		files = append(files, arg)
	}

	if len(files) == 0 {
		files = []string{"-"}
	}

	exitCode := 0
	for _, f := range files {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		data, err := readInputSource(ctx, ec, "strings", f)
		if err != nil {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			writeErrf(ec, "strings: '%s': %s\n", f, formatVFSError(err))
			exitCode = 1
			continue
		}
		var run []byte
		flush := func() {
			if len(run) >= minLen {
				fmt.Fprintln(ec.Stdout, string(run))
			}
			run = run[:0]
		}
		for idx, b := range data {
			if idx&4095 == 0 && ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			if (b >= 0x20 && b <= 0x7e) || b == '\t' {
				run = append(run, b)
			} else {
				flush()
			}
		}
		flush()
	}
	return exitCode
}

func cmdXxd(ctx context.Context, ec *ExecContext, args []string) int {
	plain := false
	hasLen := false
	maxLen := 0
	var files []string
	parseFlags := true

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "xxd", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for j := 1; j < len(arg); j++ {
				ch := arg[j]
				switch ch {
				case 'p':
					plain = true
				case 'l':
					var valStr string
					if j+1 < len(arg) {
						valStr = arg[j+1:]
						j = len(arg)
					} else if i+1 < len(args) {
						valStr = args[i+1]
						i++
					} else {
						writeErrf(ec, "xxd: option requires an argument -- 'l'\n")
						return 2
					}
					v, err := strconv.Atoi(valStr)
					if err != nil || v < 0 {
						writeErrf(ec, "xxd: invalid length '%s'\n", valStr)
						return 2
					}
					hasLen = true
					maxLen = v
				default:
					return invalidOption(ec, "xxd", rune(ch))
				}
			}
			continue
		}
		files = append(files, arg)
	}

	if len(files) > 1 {
		writeErrf(ec, "xxd: extra operand '%s'\n", files[1])
		return 2
	}

	src := "-"
	if len(files) == 1 {
		src = files[0]
	}
	data, err := readInputSource(ctx, ec, "xxd", src)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "xxd: %s: %s\n", src, formatVFSError(err))
		return 1
	}

	if hasLen && maxLen < len(data) {
		data = data[:maxLen]
	}

	if plain {
		for offset := 0; offset < len(data); offset += 30 {
			if ctx.Err() != nil {
				return ctxExitCode(ctx)
			}
			end := offset + 30
			if end > len(data) {
				end = len(data)
			}
			fmt.Fprintln(ec.Stdout, hex.EncodeToString(data[offset:end]))
		}
		return 0
	}

	for offset := 0; offset < len(data); offset += 16 {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		end := offset + 16
		if end > len(data) {
			end = len(data)
		}
		chunk := data[offset:end]

		var hexPart strings.Builder
		var asciiPart strings.Builder
		for i := 0; i < len(chunk); i++ {
			if i > 0 && i%2 == 0 {
				hexPart.WriteByte(' ')
			}
			fmt.Fprintf(&hexPart, "%02x", chunk[i])
			if chunk[i] >= 0x20 && chunk[i] <= 0x7e {
				asciiPart.WriteByte(chunk[i])
			} else {
				asciiPart.WriteByte('.')
			}
		}
		fmt.Fprintf(ec.Stdout, "%08x: %-39s  %s\n", offset, hexPart.String(), asciiPart.String())
	}
	return 0
}

func cmdBase64(ctx context.Context, ec *ExecContext, args []string) int {
	decode := false
	var files []string
	parseFlags := true

	for _, arg := range args {
		if parseFlags && arg == "--" {
			parseFlags = false
			continue
		}
		if parseFlags && arg == "--decode" {
			decode = true
			continue
		}
		if parseFlags && strings.HasPrefix(arg, "--") && len(arg) > 2 {
			return unrecognizedOption(ec, "base64", arg)
		}
		if parseFlags && strings.HasPrefix(arg, "-") && len(arg) > 1 {
			for _, ch := range arg[1:] {
				switch ch {
				case 'd', 'D':
					decode = true
				default:
					return invalidOption(ec, "base64", ch)
				}
			}
			continue
		}
		files = append(files, arg)
	}

	if len(files) > 1 {
		writeErrf(ec, "base64: extra operand '%s'\n", files[1])
		return 2
	}

	src := "-"
	if len(files) == 1 {
		src = files[0]
	}
	data, err := readInputSource(ctx, ec, "base64", src)
	if err != nil {
		if ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		writeErrf(ec, "base64: %s: %s\n", src, formatVFSError(err))
		return 1
	}

	if decode {
		cleaned := strings.NewReplacer("\r", "", "\n", "").Replace(string(data))
		decoded, err := base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			writeErrf(ec, "base64: invalid input\n")
			return 1
		}
		_, _ = ec.Stdout.Write(decoded)
		return 0
	}

	if len(data) == 0 {
		return 0
	}
	encoded := base64.StdEncoding.EncodeToString(data)
	for i := 0; i < len(encoded); i += 76 {
		if i&4095 == 0 && ctx.Err() != nil {
			return ctxExitCode(ctx)
		}
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		fmt.Fprintln(ec.Stdout, encoded[i:end])
	}
	return 0
}
