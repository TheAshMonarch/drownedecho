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

// ScenarioHint represents a progressive hint exposed to the client UI.
type ScenarioHint struct {
	Level int    `json:"level"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// ScenarioReportField describes an incident report input field rendered by the client UI.
type ScenarioReportField struct {
	ID          string `json:"id"`
	Label       string `json:"label"`
	Placeholder string `json:"placeholder"`
	Kind        string `json:"kind"`
}

// ScenarioInfo describes scenario metadata, briefing, hints, and report schema for the client UI.
type ScenarioInfo struct {
	ID               string                `json:"id"`
	Title            string                `json:"title"`
	Difficulty       string                `json:"difficulty"`
	Category         string                `json:"category"`
	EstimatedMinutes int                   `json:"estimated_minutes"`
	Brief            string                `json:"brief"`
	Hints            []ScenarioHint        `json:"hints"`
	ReportFields     []ScenarioReportField `json:"report_fields"`
}

// EvaluationCheck describes the outcome of a single IOC or containment verification check.
type EvaluationCheck struct {
	ID     string `json:"id"`
	Label  string `json:"label"`
	Passed bool   `json:"passed"`
	Detail string `json:"detail"`
}

// EvaluationResult summarizes grading results and any collateral damage for a session.
type EvaluationResult struct {
	Passed           bool              `json:"passed"`
	Score            int               `json:"score"`
	MaxScore         int               `json:"max_score"`
	Checks           []EvaluationCheck `json:"checks"`
	CollateralDamage []string          `json:"collateral_damage"`
	Summary          string            `json:"summary"`
}

// ScenarioCatalog manages selectable SOC/DFIR scenarios, interactive drill sessions,
// and session incident evaluation.
type ScenarioCatalog interface {
	ListScenarios() []ScenarioInfo
	RunScenario(ctx context.Context, scenarioID, sessionID string, in io.Reader, out io.Writer, resizeCh <-chan PtySize) error
	EvaluateSession(ctx context.Context, sessionID string, answers map[string]string) (EvaluationResult, error)
}
