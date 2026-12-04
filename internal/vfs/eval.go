package vfs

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
