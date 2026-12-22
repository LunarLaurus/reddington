// Package engine defines the deterministic candidate generator contract.
// Agents and models are candidate producers only; they never verify or merge.
package engine

// Candidate is one deterministic, meaning-preserving rewrite of a base tree.
type Candidate struct {
	Name  string            `json:"name"`
	Kind  string            `json:"kind"`
	Files map[string][]byte `json:"files"`
}

// Outcome is the compact result of evaluating a candidate.
type Outcome struct {
	Key        string `json:"key"`
	Name       string `json:"name"`
	Outcome    string `json:"outcome"`
	Score      int    `json:"score"`
	Cached     bool   `json:"cached"`
	Shape      string `json:"shape"`
	BuildError bool   `json:"build_error"`
	Regression bool   `json:"regression"`
	ElapsedMS  int64  `json:"elapsed_ms"`
}

// Generator yields candidates for one slice of the deterministic search space.
type Generator interface {
	Kind() string
	Generate(baseHash string, shardIndex, shardCount int) ([]Candidate, error)
}
