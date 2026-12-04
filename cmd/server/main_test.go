package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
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

type syncTranscript struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (s *syncTranscript) WriteString(v string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf.WriteString(v)
}

func (s *syncTranscript) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func (s *syncTranscript) WaitFor(t *testing.T, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if strings.Contains(s.String(), want) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %q in transcript:\n%s", want, s.String())
}

func TestEndToEndMultiScenarioCatalogAndEvaluation(t *testing.T) {
	worldsDir := filepath.Join("..", "..", "worlds")
	webDir := filepath.Join("..", "..", "web")

	mux, terminal, err := buildServerMux("", worldsDir, webDir, server.Config{
		InputRate:  4096,
		InputBurst: 8192,
	})
	if err != nil {
		t.Fatalf("buildServerMux: %v", err)
	}
	defer terminal.Shutdown()

	ts := httptest.NewServer(mux)
	defer ts.Close()

	// 1. GET /api/scenarios returns both scenarios ordered by Act without leaking evaluation secrets.
	resp, err := http.Get(ts.URL + "/api/scenarios")
	if err != nil {
		t.Fatalf("GET /api/scenarios: %v", err)
	}
	rawBody, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/scenarios status=%d err=%v body=%s", resp.StatusCode, err, string(rawBody))
	}
	for _, secret := range []string{"telemetry_ops", "04:18:33", "ECH0-7749-DROWNED", "ECHO-DROWNED-7749-ABYSSAL"} {
		if strings.Contains(string(rawBody), secret) {
			t.Fatalf("/api/scenarios leaked evaluation secret %q: %s", secret, string(rawBody))
		}
	}
	var scenarios []server.ScenarioInfo
	if err := json.Unmarshal(rawBody, &scenarios); err != nil {
		t.Fatalf("unmarshal /api/scenarios: %v", err)
	}
	if len(scenarios) != 2 || scenarios[0].ID != "act1-abyssal-relay" || scenarios[1].ID != "drill2-auth-log" {
		t.Fatalf("unexpected scenarios: %+v", scenarios)
	}
	for _, sc := range scenarios {
		if sc.Brief == "" || len(sc.Hints) == 0 || len(sc.ReportFields) == 0 {
			t.Fatalf("scenario %q missing metadata: %+v", sc.ID, sc)
		}
	}

	dialScenario := func(t *testing.T, scenarioID string) (context.Context, context.CancelFunc, *websocket.Conn, string, *syncTranscript, <-chan struct{}) {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		wsURL := "ws" + strings.TrimPrefix(ts.URL, "http") + "/ws?scenario=" + scenarioID
		conn, _, err := websocket.Dial(ctx, wsURL, nil)
		if err != nil {
			cancel()
			t.Fatalf("websocket.Dial(%s): %v", scenarioID, err)
		}
		transcript := &syncTranscript{}
		sessionCh := make(chan string, 1)
		closedCh := make(chan struct{})
		go func() {
			defer close(closedCh)
			for {
				var frame server.ServerFrame
				if err := wsjson.Read(ctx, conn, &frame); err != nil {
					return
				}
				switch frame.Type {
				case "session":
					select {
					case sessionCh <- frame.Data:
					default:
					}
				case "output":
					transcript.WriteString(frame.Data)
				case "status":
					if frame.Data == "closed" {
						return
					}
				}
			}
		}()
		var sessionID string
		select {
		case sessionID = <-sessionCh:
		case <-ctx.Done():
			conn.CloseNow()
			cancel()
			t.Fatalf("timed out waiting for session frame on %s", scenarioID)
		}
		return ctx, cancel, conn, sessionID, transcript, closedCh
	}

	postEvaluate := func(t *testing.T, sessionID string, answers map[string]string) server.EvaluationResult {
		t.Helper()
		payload, err := json.Marshal(map[string]any{
			"sessionId": sessionID,
			"answers":   answers,
		})
		if err != nil {
			t.Fatalf("marshal evaluate payload: %v", err)
		}
		r, err := http.Post(ts.URL+"/api/evaluate", "application/json", bytes.NewReader(payload))
		if err != nil {
			t.Fatalf("POST /api/evaluate: %v", err)
		}
		defer r.Body.Close()
		b, _ := io.ReadAll(r.Body)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("POST /api/evaluate status=%d body=%s", r.StatusCode, string(b))
		}
		var res server.EvaluationResult
		if err := json.Unmarshal(b, &res); err != nil {
			t.Fatalf("unmarshal evaluation result: %v", err)
		}
		return res
	}

	// 2. Drill 1 over WebSocket: verify ss -tunap output, kill 412, and evaluate live session.
	ctx1, cancel1, conn1, sid1, tr1, closed1 := dialScenario(t, "act1-abyssal-relay")
	defer cancel1()
	defer conn1.CloseNow()

	for _, cmd := range []string{"ss -tunap\r", "kill 412\r", "echo CONTAINED_1\r"} {
		if err := wsjson.Write(ctx1, conn1, server.ClientFrame{Type: "input", Data: cmd}); err != nil {
			t.Fatalf("write %q: %v", cmd, err)
		}
	}
	tr1.WaitFor(t, "CONTAINED_1", 5*time.Second)
	out1 := tr1.String()
	if !strings.Contains(out1, "198.51.100.44:9001") || !strings.Contains(out1, "0.0.0.0:*") {
		t.Fatalf("Drill 1 ss output missing expected endpoints:\n%s", out1)
	}
	res1 := postEvaluate(t, sid1, map[string]string{
		"rogue_pid":      "412",
		"c2_addr":        "198.51.100.44:9001",
		"override_token": "ECH0-7749-DROWNED",
		"relay_key":      "ECHO-DROWNED-7749-ABYSSAL",
	})
	if !res1.Passed || res1.Score != 5 || res1.MaxScore != 5 || len(res1.CollateralDamage) != 0 {
		t.Fatalf("Drill 1 evaluation = %+v, want Passed=true 5/5 no collateral", res1)
	}
	_ = wsjson.Write(ctx1, conn1, server.ClientFrame{Type: "input", Data: "exit\r"})
	select {
	case <-closed1:
	case <-ctx1.Done():
		t.Fatalf("Drill 1 session did not close on exit")
	}

	// 3. Drill 2 over WebSocket: verify supplementary adm group allows reading /var/log/auth.log and evaluate.
	ctx2, cancel2, conn2, sid2, tr2, closed2 := dialScenario(t, "drill2-auth-log")
	defer cancel2()
	defer conn2.CloseNow()

	for _, cmd := range []string{"grep \"Accepted password\" /var/log/auth.log\r", "echo DONE_2\r"} {
		if err := wsjson.Write(ctx2, conn2, server.ClientFrame{Type: "input", Data: cmd}); err != nil {
			t.Fatalf("write %q: %v", cmd, err)
		}
	}
	tr2.WaitFor(t, "DONE_2", 5*time.Second)
	out2 := tr2.String()
	if !strings.Contains(out2, "Accepted password for telemetry_ops from 203.0.113.77") {
		t.Fatalf("Drill 2 grep missing expected auth.log match:\n%s", out2)
	}
	if strings.Contains(out2, "Permission denied") {
		t.Fatalf("Drill 2 hit unexpected Permission denied:\n%s", out2)
	}
	res2 := postEvaluate(t, sid2, map[string]string{
		"attacker_ip":      "203.0.113.77",
		"compromised_user": "telemetry_ops",
		"compromise_time":  "04:18:33Z",
	})
	if !res2.Passed || res2.Score != 3 || res2.MaxScore != 3 || len(res2.CollateralDamage) != 0 {
		t.Fatalf("Drill 2 evaluation = %+v, want Passed=true 3/3 no collateral", res2)
	}
	_ = wsjson.Write(ctx2, conn2, server.ClientFrame{Type: "input", Data: "exit\r"})
	select {
	case <-closed2:
	case <-ctx2.Done():
		t.Fatalf("Drill 2 session did not close on exit")
	}
}
