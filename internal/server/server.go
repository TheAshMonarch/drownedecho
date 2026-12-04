package server

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/coder/websocket/wsjson"
)

// ClientFrame is the JSON protocol sent by the terminal client. Input text is
// UTF-8; resize dimensions are bounded by PtySize's uint16 fields.
type ClientFrame struct {
	Type string `json:"type"`
	Data string `json:"data,omitempty"`
	PtySize
}

// ServerFrame is the JSON protocol emitted to the terminal client.
type ServerFrame struct {
	Type    string `json:"type"`
	Data    string `json:"data,omitempty"`
	Message string `json:"message,omitempty"`
}

// Config controls session input throttling. Zero values use safe defaults.
type Config struct {
	InputRate  float64 // tokens per second
	InputBurst int
	MaxFrame   int64
}

type Handler struct {
	runner     SessionRunner
	config     Config
	nextID     atomic.Uint64
	sessionsMu sync.Mutex
	sessions   map[*websocket.Conn]context.CancelFunc
}

func NewHandler(runner SessionRunner, config Config) *Handler {
	if config.InputRate <= 0 {
		config.InputRate = 120
	}
	if config.InputBurst <= 0 {
		config.InputBurst = 240
	}
	if config.MaxFrame <= 0 {
		config.MaxFrame = 64 << 10
	}
	return &Handler{runner: runner, config: config, sessions: make(map[*websocket.Conn]context.CancelFunc)}
}

// Shutdown cancels all active sessions and closes their WebSocket connections.
func (h *Handler) Shutdown() {
	h.sessionsMu.Lock()
	sessions := make(map[*websocket.Conn]context.CancelFunc, len(h.sessions))
	for conn, cancel := range h.sessions {
		sessions[conn] = cancel
	}
	h.sessionsMu.Unlock()
	for conn, cancel := range sessions {
		cancel()
		_ = conn.Close(websocket.StatusGoingAway, "server shutting down")
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.Close(websocket.StatusNormalClosure, "session closed")
	conn.SetReadLimit(h.config.MaxFrame)
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	h.sessionsMu.Lock()
	h.sessions[conn] = cancel
	h.sessionsMu.Unlock()
	defer func() { h.sessionsMu.Lock(); delete(h.sessions, conn); h.sessionsMu.Unlock() }()
	inR, inW := io.Pipe()
	defer inR.Close()
	defer inW.Close()
	resizeCh := make(chan PtySize, 8)
	var writeMu sync.Mutex
	write := func(frame ServerFrame) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		return wsjson.Write(r.Context(), conn, frame)
	}
	sendError := func(message string) { _ = write(ServerFrame{Type: "error", Message: message}) }
	if err := write(ServerFrame{Type: "status", Data: "connected"}); err != nil {
		return
	}
	sessionID := "session-" + uintString(h.nextID.Add(1))
	if err := write(ServerFrame{Type: "session", Data: sessionID}); err != nil {
		return
	}
	scenarioID := r.URL.Query().Get("scenario")
	catalog, hasCatalog := h.runner.(ScenarioCatalog)
	runDone := make(chan error, 1)
	var closeOnce sync.Once
	finishSession := func(runErr error) {
		closeOnce.Do(func() {
			if runErr != nil && !errors.Is(runErr, context.Canceled) {
				sendError(runErr.Error())
			}
			_ = write(ServerFrame{Type: "status", Data: "closed"})
			_ = inR.Close()
			_ = conn.Close(websocket.StatusNormalClosure, "session closed")
		})
	}
	go func() {
		var err error
		if hasCatalog && scenarioID != "" {
			err = catalog.RunScenario(ctx, scenarioID, sessionID, inR, frameWriter{ctx: ctx, write: write}, resizeCh)
		} else {
			err = h.runner.Run(ctx, sessionID, inR, frameWriter{ctx: ctx, write: write}, resizeCh)
		}
		finishSession(err)
		runDone <- err
	}()
	limiter := newTokenBucket(float64(h.config.InputBurst), h.config.InputRate)
	for {
		var frame ClientFrame
		if err := wsjson.Read(ctx, conn, &frame); err != nil {
			break
		}
		switch frame.Type {
		case "input":
			if !limiter.Allow(float64(len(frame.Data))) {
				sendError("input rate limit exceeded")
				continue
			}
			if _, err := io.WriteString(inW, frame.Data); err != nil {
				cancel()
				break
			}
		case "resize":
			if frame.Cols == 0 || frame.Rows == 0 {
				sendError("resize dimensions must be positive")
				continue
			}
			select {
			case resizeCh <- frame.PtySize:
			default:
				select {
				case <-resizeCh:
				default:
				}
				select {
				case resizeCh <- frame.PtySize:
				default:
				}
			}
		default:
			sendError("unknown frame type")
		}
		select {
		case <-runDone:
			return
		default:
		}
	}
	cancel()
	_ = inW.Close()
	close(resizeCh)
	select {
	case err := <-runDone:
		finishSession(err)
	case <-time.After(2 * time.Second):
	}
}

func (h *Handler) HandleScenarios(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	catalog, ok := h.runner.(ScenarioCatalog)
	if !ok {
		http.Error(w, "scenario catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(catalog.ListScenarios())
}

func (h *Handler) HandleEvaluate(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	catalog, ok := h.runner.(ScenarioCatalog)
	if !ok {
		http.Error(w, "scenario catalog unavailable", http.StatusServiceUnavailable)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	var req struct {
		SessionID string            `json:"sessionId"`
		Answers   map[string]string `json:"answers"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.SessionID == "" {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	result, err := catalog.EvaluateSession(r.Context(), req.SessionID, req.Answers)
	if err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(result)
}

type frameWriter struct {
	ctx   context.Context
	write func(ServerFrame) error
}

func (w frameWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if err := w.write(ServerFrame{Type: "output", Data: string(p)}); err != nil {
		return 0, err
	}
	return len(p), nil
}

type tokenBucket struct {
	mu                     sync.Mutex
	tokens, capacity, rate float64
	last                   time.Time
}

func newTokenBucket(capacity, rate float64) *tokenBucket {
	return &tokenBucket{tokens: capacity, capacity: capacity, rate: rate, last: time.Now()}
}
func (b *tokenBucket) Allow(n float64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := time.Now()
	b.tokens += now.Sub(b.last).Seconds() * b.rate
	if b.tokens > b.capacity {
		b.tokens = b.capacity
	}
	b.last = now
	if n > b.tokens {
		return false
	}
	b.tokens -= n
	return true
}

func uintString(n uint64) string {
	var b [20]byte
	i := len(b)
	for {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
		if n == 0 {
			break
		}
	}
	return string(b[i:])
}

// decodeFrame is kept small and explicit to make protocol validation testable.
func decodeFrame(data []byte) (ClientFrame, error) {
	var f ClientFrame
	err := json.Unmarshal(data, &f)
	if err == nil && f.Type == "" {
		err = errors.New("missing frame type")
	}
	return f, err
}
