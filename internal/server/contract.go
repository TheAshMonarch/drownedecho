package server

import (
	"context"
	"io"
)

// PtySize represents terminal dimensions sent by xterm.js resize frames.
type PtySize struct {
	Cols uint16 `json:"cols"`
	Rows uint16 `json:"rows"`
}

// SessionRunner runs an interactive shell session over a virtual PTY stream.
// internal/shell provides the concrete implementation wired in cmd/server.
type SessionRunner interface {
	Run(ctx context.Context, sessionID string, in io.Reader, out io.Writer, resizeCh <-chan PtySize) error
}
