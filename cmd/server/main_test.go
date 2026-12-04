package main

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
	"github.com/theashmonarch/echoes-of-the-drowned/internal/server"
)

func TestBuildServerMuxErrorHandling(t *testing.T) {
	worldPath := filepath.Join("..", "..", "worlds", "act1.yaml")
	webDir := filepath.Join("..", "..", "web")

	if _, _, err := buildServerMux("/nonexistent/world.yaml", "", webDir, server.Config{}); err == nil {
		t.Fatal("expected error for missing world manifest")
	}
	if _, _, err := buildServerMux(worldPath, "", "/nonexistent/web", server.Config{}); err == nil {
		t.Fatal("expected error for missing web directory")
	}
	if _, _, err := buildServerMux(worldPath, "", worldPath, server.Config{}); err == nil {
		t.Fatal("expected error when web path is a file instead of directory")
	}
}

func TestEndToEndWebAndAct1WebSocketPlaythrough(t *testing.T) {
	worldPath := filepath.Join("..", "..", "worlds", "act1.yaml")
	webDir := filepath.Join("..", "..", "web")

	mux, terminal, err := buildServerMux(worldPath, "", webDir, server.Config{
		InputRate:  4096,
		InputBurst: 8192,
	})
	if err != nil {
		t.Fatalf("buildServerMux: %v", err)
	}
	defer terminal.Shutdown()

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. Verify static frontend assets are served cleanly.
	for _, asset := range []string{"/", "/style.css", "/app.js"} {
		resp, err := http.Get(ts.URL + asset)
		if err != nil {
			t.Fatalf("GET %s: %v", asset, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(body) == 0 {
			t.Fatalf("GET %s status=%d len=%d", asset, resp.StatusCode, len(body))
		}
	}

	// 2. Connect over WebSocket like xterm.js and solve Act 1 using '\r' Enter frames,
	// resize frames, and backspace editing.
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer conn.CloseNow()

	var transcript strings.Builder
	closedCh := make(chan struct{})
	errFrames := make(chan string, 4)

	go func() {
		defer close(closedCh)
		for {
			var frame server.ServerFrame
			if err := wsjson.Read(ctx, conn, &frame); err != nil {
				return
			}
			switch frame.Type {
			case "output":
				transcript.WriteString(frame.Data)
			case "error":
				select {
				case errFrames <- frame.Message:
				default:
				}
			case "status":
				if frame.Data == "closed" {
					return
				}
			}
		}
	}()

	if err := wsjson.Write(ctx, conn, server.ClientFrame{
		Type:    "resize",
		PtySize: server.PtySize{Cols: 100, Rows: 32},
	}); err != nil {
		t.Fatalf("send resize: %v", err)
	}

	// Simulate xterm.js inputs (including a typo corrected via DEL \x7f and \r on Enter).
	commands := []string{
		"pwdd\x7f\r",
		"whoami\r",
		"base64 -d /opt/telemetry/packet.b64\r",
		"strings /var/spool/telemetry/exfil_chunk.bin\r",
		"kill 412\r",
		"cat /var/log/relay_alert.log\r",
		"cat /opt/telemetry/vault/relay_key.enc\r",
		"chmod 0400 /opt/telemetry/vault/relay_key.enc\r",
		"cat /opt/telemetry/vault/relay_key.enc\r",
		"exit\r",
	}
	for _, cmd := range commands {
		if err := wsjson.Write(ctx, conn, server.ClientFrame{Type: "input", Data: cmd}); err != nil {
			t.Fatalf("send input %q: %v", cmd, err)
		}
	}

	select {
	case <-closedCh:
	case <-ctx.Done():
		t.Fatalf("timed out waiting for session to close; transcript so far:\n%s", transcript.String())
	}

	select {
	case msg := <-errFrames:
		t.Fatalf("unexpected server error frame: %s", msg)
	default:
	}

	out := transcript.String()
	expected := []string{
		"ABYSSAL RELAY NODE 01",
		"investigator@abyssal-relay-01:~$ ",
		"/home/investigator",
		"OPERATOR_OVERRIDE: check /var/spool/telemetry/exfil_chunk.bin and sever PID 412",
		"OVERRIDE_TOKEN=ECH0-7749-DROWNED",
		"ALERT: abyssal-exfil (pid 412) terminated",
		"Permission denied",
		"RELAY_KEY=ECHO-DROWNED-7749-ABYSSAL",
	}
	for _, want := range expected {
		if !strings.Contains(out, want) {
			t.Fatalf("WebSocket playthrough output missing %q\nfull transcript:\n%s", want, out)
		}
	}
}

func TestEndToEndWebSocketRateLimitAndShutdown(t *testing.T) {
	worldPath := filepath.Join("..", "..", "worlds", "act1.yaml")
	webDir := filepath.Join("..", "..", "web")

	mux, terminal, err := buildServerMux(worldPath, "", webDir, server.Config{
		InputRate:  10,
		InputBurst: 8,
	})
	if err != nil {
		t.Fatalf("buildServerMux: %v", err)
	}

	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws"
	conn, _, err := websocket.Dial(ctx, wsURL, nil)
	if err != nil {
		t.Fatalf("websocket.Dial: %v", err)
	}
	defer conn.CloseNow()

	// Exceed InputBurst (8 bytes) in one frame -> expect rate-limit error frame.
	if err := wsjson.Write(ctx, conn, server.ClientFrame{Type: "input", Data: "echo flood-exceeding-burst\r"}); err != nil {
		t.Fatalf("write flood input: %v", err)
	}

	gotRateLimit := false
	for i := 0; i < 6; i++ {
		var frame server.ServerFrame
		if err := wsjson.Read(ctx, conn, &frame); err != nil {
			t.Fatalf("read frame: %v", err)
		}
		if frame.Type == "error" && strings.Contains(frame.Message, "rate limit") {
			gotRateLimit = true
			break
		}
	}
	if !gotRateLimit {
		t.Fatal("expected input rate limit error frame")
	}

	// Verify Shutdown closes active session cleanly.
	terminal.Shutdown()
	readCtx, readCancel := context.WithTimeout(context.Background(), time.Second)
	defer readCancel()
	for {
		var frame server.ServerFrame
		if err := wsjson.Read(readCtx, conn, &frame); err != nil {
			break
		}
	}
}
