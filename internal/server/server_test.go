package server

import (
	"context"
	"io"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

type mockRunner struct {
	started chan struct{}
	resizes chan PtySize
	mu      sync.Mutex
	input   strings.Builder
	closed  chan struct{}
}

func newMockRunner() *mockRunner {
	return &mockRunner{started: make(chan struct{}), resizes: make(chan PtySize, 4), closed: make(chan struct{})}
}
func (m *mockRunner) Run(ctx context.Context, _ string, in io.Reader, out io.Writer, resizes <-chan PtySize) error {
	close(m.started)
	_, _ = io.WriteString(out, "hello from the abyss\r\n")
	go func() {
		for {
			select {
			case size, ok := <-resizes:
				if !ok {
					return
				}
				m.resizes <- size
			case <-ctx.Done():
				return
			}
		}
	}()
	buf := make([]byte, 128)
	for {
		n, err := in.Read(buf)
		if n > 0 {
			m.mu.Lock()
			m.input.Write(buf[:n])
			m.mu.Unlock()
		}
		if err != nil {
			close(m.closed)
			if err == io.EOF {
				return nil
			}
			return err
		}
		select {
		case <-ctx.Done():
			close(m.closed)
			return ctx.Err()
		default:
		}
	}
}

func TestDecodeFrame(t *testing.T) {
	cases := []struct {
		name, input string
		wantType    string
		wantErr     bool
	}{{"input", `{"type":"input","data":"pwd\n"}`, "input", false}, {"resize", `{"type":"resize","cols":80,"rows":24}`, "resize", false}, {"missing type", `{"data":"x"}`, "", true}, {"invalid json", `{`, "", true}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := decodeFrame([]byte(tc.input))
			if (err != nil) != tc.wantErr {
				t.Fatalf("err=%v", err)
			}
			if err == nil && got.Type != tc.wantType {
				t.Fatalf("type=%q want %q", got.Type, tc.wantType)
			}
		})
	}
}

func TestTokenBucket(t *testing.T) {
	cases := []struct {
		name  string
		costs []float64
		want  []bool
	}{{"capacity", []float64{2, 1}, []bool{true, false}}, {"refill", []float64{1}, []bool{true}}}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newTokenBucket(2, 1000)
			if tc.name == "refill" {
				b.tokens = 0
				b.last = time.Now().Add(-time.Second)
			}
			for i, cost := range tc.costs {
				if got := b.Allow(cost); got != tc.want[i] {
					t.Fatalf("Allow(%v)=%v want %v", cost, got, tc.want[i])
				}
			}
		})
	}
}

func TestWebSocketSessionStreamingResizeAndDisconnect(t *testing.T) {
	runner := newMockRunner()
	handler := NewHandler(runner, Config{})
	srv := httptest.NewServer(handler)
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	var status ServerFrame
	if err = wsjson.Read(ctx, c, &status); err != nil {
		t.Fatal(err)
	}
	if status.Type != "status" || status.Data != "connected" {
		t.Fatalf("handshake frame: %+v", status)
	}
	var output ServerFrame
	if err = wsjson.Read(ctx, c, &output); err != nil {
		t.Fatal(err)
	}
	if output.Type != "output" || !strings.Contains(output.Data, "hello from the abyss") {
		t.Fatalf("output frame: %+v", output)
	}
	if err = wsjson.Write(ctx, c, ClientFrame{Type: "resize", PtySize: PtySize{Cols: 91, Rows: 31}}); err != nil {
		t.Fatal(err)
	}
	select {
	case got := <-runner.resizes:
		if got != (PtySize{Cols: 91, Rows: 31}) {
			t.Fatalf("resize=%+v", got)
		}
	case <-ctx.Done():
		t.Fatal("resize not forwarded")
	}
	if err = wsjson.Write(ctx, c, ClientFrame{Type: "input", Data: "whoami\n"}); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Second)
	for {
		runner.mu.Lock()
		got := runner.input.String()
		runner.mu.Unlock()
		if got == "whoami\n" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("input not forwarded, got %q", got)
		}
		time.Sleep(time.Millisecond)
	}
	_ = c.Close(websocket.StatusNormalClosure, "done")
	select {
	case <-runner.closed:
	case <-ctx.Done():
		t.Fatal("runner did not stop on disconnect")
	}
}

func TestWebSocketRateLimit(t *testing.T) {
	runner := newMockRunner()
	srv := httptest.NewServer(NewHandler(runner, Config{InputRate: 1, InputBurst: 2}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	var f ServerFrame
	_ = wsjson.Read(ctx, c, &f)
	_ = wsjson.Read(ctx, c, &f)
	if err = wsjson.Write(ctx, c, ClientFrame{Type: "input", Data: "ab"}); err != nil {
		t.Fatal(err)
	}
	if err = wsjson.Write(ctx, c, ClientFrame{Type: "input", Data: "c"}); err != nil {
		t.Fatal(err)
	}
	if err = wsjson.Read(ctx, c, &f); err != nil {
		t.Fatal(err)
	}
	if f.Type != "error" || !strings.Contains(f.Message, "rate limit") {
		t.Fatalf("rate limit frame: %+v", f)
	}
	_ = c.Close(websocket.StatusNormalClosure, "done")
}

func TestWebSocketServerShutdownCancelsRunner(t *testing.T) {
	runner := newMockRunner()
	handler := NewHandler(runner, Config{})
	srv := httptest.NewServer(handler)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	c, _, err := websocket.Dial(ctx, "ws"+strings.TrimPrefix(srv.URL, "http")+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	var f ServerFrame
	if err := wsjson.Read(ctx, c, &f); err != nil {
		t.Fatal(err)
	}
	if err := wsjson.Read(ctx, c, &f); err != nil {
		t.Fatal(err)
	}
	shutdownDone := make(chan struct{})
	go func() { handler.Shutdown(); srv.Close(); close(shutdownDone) }()
	select {
	case <-runner.closed:
	case <-ctx.Done():
		t.Fatal("runner did not stop on server shutdown")
	}
	select {
	case <-shutdownDone:
	case <-ctx.Done():
		t.Fatal("HTTP server did not shut down")
	}
}
