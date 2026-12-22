// Package metrics derives public aggregates from the authoritative JSONL
// ledger and keeps prior knowledge inside strict project/config boundaries.
// Contributor identity never appears in published output.
package metrics

import (
	"encoding/json"
	"errors"
	"fmt"
	"sort"
)

// Event is one ledger record used for aggregation.
type Event struct {
	TSUnix        int64  `json:"ts_unix"`
	ProjectID     string `json:"project_id"`
	ConfigHash    string `json:"config_hash"`
	CompilerID    string `json:"compiler_id"`
	JobKey        string `json:"job_key"`
	Generator     string `json:"generator"`
	ContributorID string `json:"contributor_id"`
	Kind          string `json:"kind"`
	Score         int    `json:"score"`
	Accepted      bool   `json:"accepted"`
	Cached        bool   `json:"cached"`
	Regression    bool   `json:"regression"`
	BuildError    bool   `json:"build_error"`
	ElapsedMS     int64  `json:"elapsed_ms"`
}

// Aggregate is the public, per-project-generation, per-generator summary.
type Aggregate struct {
	ProjectID   string `json:"project_id"`
	ConfigHash  string `json:"config_hash"`
	Generator   string `json:"generator"`
	Candidates  int    `json:"candidates"`
	CacheHits   int    `json:"cache_hits"`
	BuildErrors int    `json:"build_errors"`
	Regressions int    `json:"regressions"`
	Accepted    int    `json:"accepted"`
	BestScore   int    `json:"best_score"`
	// ClosestScore is the lowest score among results that built, 0 for a match; nil when none did. For a func-bytes project
	// smaller is closer, unlike BestScore, which keeps the largest value.
	ClosestScore *int  `json:"closest_score,omitempty"`
	ElapsedMS    int64 `json:"elapsed_ms"`
}

// Prior is a lesson or example bound to the exact inputs it describes.
type Prior struct {
	ProjectID  string `json:"project_id"`
	ConfigHash string `json:"config_hash"`
	CompilerID string `json:"compiler_id"`
	InputHash  string `json:"input_hash"`
	Lesson     string `json:"lesson"`
}

var allowedKinds = map[string]bool{
	"lease": true, "result": true, "reject": true, "verify": true, "merge": true,
}

// Compute groups events by (project, config hash, generator) in stable order.
// Generator is part of the key so a profile's cost and hit rate cannot be
// blended into another profile's numbers.
func Compute(events []Event) ([]Aggregate, error) {
	byKey := make(map[string]*Aggregate)
	for _, e := range events {
		if !allowedKinds[e.Kind] {
			return nil, fmt.Errorf("metrics: unknown event kind %q", e.Kind)
		}
		if e.ProjectID == "" || e.ConfigHash == "" {
			return nil, errors.New("metrics: event missing project or config hash")
		}
		key := e.ProjectID + "\x00" + e.ConfigHash + "\x00" + e.Generator
		a := byKey[key]
		if a == nil {
			a = &Aggregate{ProjectID: e.ProjectID, ConfigHash: e.ConfigHash, Generator: e.Generator}
			byKey[key] = a
		}
		if e.Kind == "result" {
			a.Candidates++
		}
		if e.Cached {
			a.CacheHits++
		}
		if e.BuildError {
			a.BuildErrors++
		}
		if e.Regression {
			a.Regressions++
		}
		if e.Accepted {
			a.Accepted++
		}
		if e.Kind == "result" && !e.BuildError && (a.ClosestScore == nil || e.Score < *a.ClosestScore) {
			score := e.Score
			a.ClosestScore = &score
		}
		if e.Score > a.BestScore {
			a.BestScore = e.Score
		}
		a.ElapsedMS += e.ElapsedMS
	}
	keys := make([]string, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]Aggregate, 0, len(keys))
	for _, k := range keys {
		out = append(out, *byKey[k])
	}
	return out, nil
}

// PublicJSON serialises aggregates for the signed public feed. Aggregate has
// no contributor fields by construction.
func PublicJSON(aggs []Aggregate) ([]byte, error) {
	return json.MarshalIndent(aggs, "", "  ")
}

// FilterPriors returns only priors for the exact project generation whose
// input hash is present. A prior without an input hash is a stale verdict and
// is not trusted.
func FilterPriors(priors []Prior, projectID, configHash string) []Prior {
	var out []Prior
	for _, p := range priors {
		if p.ProjectID == projectID && p.ConfigHash == configHash && p.InputHash != "" {
			out = append(out, p)
		}
	}
	return out
}
