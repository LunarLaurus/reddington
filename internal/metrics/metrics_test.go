package metrics

import (
	"encoding/json"
	"strings"
	"testing"
)

func sampleEvents() []Event {
	return []Event{
		{TSUnix: 1, ProjectID: "bh", ConfigHash: "h1", JobKey: "j1", ContributorID: "alice", Kind: "result", Score: 10, Accepted: false, Cached: true, ElapsedMS: 5},
		{TSUnix: 2, ProjectID: "bh", ConfigHash: "h1", JobKey: "j2", ContributorID: "bob", Kind: "result", Score: 30, Accepted: true, ElapsedMS: 7},
		{TSUnix: 3, ProjectID: "other", ConfigHash: "h1", JobKey: "j3", ContributorID: "alice", Kind: "result", Score: 99, Accepted: true, ElapsedMS: 1},
		{TSUnix: 4, ProjectID: "bh", ConfigHash: "h2", JobKey: "j4", ContributorID: "bob", Kind: "result", Score: 5, Accepted: false, BuildError: true, ElapsedMS: 2},
	}
}

func TestComputeTracksTheClosestScoreOfResultsThatBuilt(t *testing.T) {
	events := []Event{
		{ProjectID: "p", ConfigHash: "h", Generator: "perm", Kind: "result", Score: 1 << 40},
		{ProjectID: "p", ConfigHash: "h", Generator: "perm", Kind: "result", Score: 1 << 30},
		{ProjectID: "p", ConfigHash: "h", Generator: "perm", Kind: "result", BuildError: true},
		{ProjectID: "p", ConfigHash: "h", Generator: "none", Kind: "result", BuildError: true},
		{ProjectID: "p", ConfigHash: "h", Generator: "hit", Kind: "result", Score: 0},
		{ProjectID: "p", ConfigHash: "h", Generator: "hit", Kind: "result", Score: 7},
	}
	aggs, err := Compute(events)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]*int{}
	for _, a := range aggs {
		got[a.Generator] = a.ClosestScore
	}
	if got["perm"] == nil || *got["perm"] != 1<<30 {
		t.Errorf("perm closest = %v, want %d: a build error scores 0 but is not a candidate", got["perm"], 1<<30)
	}
	if got["none"] != nil {
		t.Errorf("a generator whose results all failed to build has no closest score, got %d", *got["none"])
	}
	if got["hit"] == nil || *got["hit"] != 0 {
		t.Errorf("hit closest = %v, want 0 for a match", got["hit"])
	}
}

func TestComputeSeparatesGenerators(t *testing.T) {
	events := []Event{
		{ProjectID: "bh", ConfigHash: "h1", Generator: "permute", Kind: "result", Score: 4, ElapsedMS: 10},
		{ProjectID: "bh", ConfigHash: "h1", Generator: "solve:addr", Kind: "result", Score: 1, Accepted: true, ElapsedMS: 7},
		{ProjectID: "bh", ConfigHash: "h1", Generator: "solve:literals", Kind: "result", BuildError: true, ElapsedMS: 3},
	}
	aggs, err := Compute(events)
	if err != nil {
		t.Fatal(err)
	}
	if len(aggs) != 3 {
		t.Fatalf("got %d aggregates: %+v", len(aggs), aggs)
	}
	byGen := make(map[string]Aggregate, len(aggs))
	for _, a := range aggs {
		byGen[a.Generator] = a
	}
	if byGen["permute"].BestScore != 4 || byGen["permute"].ElapsedMS != 10 {
		t.Fatalf("permute aggregate = %+v", byGen["permute"])
	}
	if byGen["solve:addr"].Accepted != 1 || byGen["solve:addr"].BestScore != 1 {
		t.Fatalf("solve:addr aggregate = %+v", byGen["solve:addr"])
	}
	if byGen["solve:literals"].BuildErrors != 1 {
		t.Fatalf("solve:literals aggregate = %+v", byGen["solve:literals"])
	}
}

func TestComputeSeparatesProjectsAndConfigHashes(t *testing.T) {
	aggs, err := Compute(sampleEvents())
	if err != nil {
		t.Fatal(err)
	}
	if len(aggs) != 3 {
		t.Fatalf("got %d aggregates: %+v", len(aggs), aggs)
	}
	byKey := make(map[string]Aggregate)
	for _, a := range aggs {
		byKey[a.ProjectID+"/"+a.ConfigHash] = a
	}
	if got := byKey["bh/h1"].BestScore; got != 30 {
		t.Fatalf("bh/h1 best score = %d", got)
	}
	if got := byKey["bh/h1"].Candidates; got != 2 {
		t.Fatalf("bh/h1 candidates = %d, want 2", got)
	}
	if got := byKey["bh/h1"].CacheHits; got != 1 {
		t.Fatalf("bh/h1 cache hits = %d", got)
	}
	if got := byKey["bh/h2"].BuildErrors; got != 1 {
		t.Fatalf("bh/h2 build errors = %d", got)
	}
	if got := byKey["other/h1"].BestScore; got != 99 {
		t.Fatalf("other/h1 best score = %d", got)
	}
}

func TestComputeDeterministicOrdering(t *testing.T) {
	first, err := Compute(sampleEvents())
	if err != nil {
		t.Fatal(err)
	}
	second, err := Compute(sampleEvents())
	if err != nil {
		t.Fatal(err)
	}
	for i := range first {
		if first[i].ProjectID != second[i].ProjectID || first[i].ConfigHash != second[i].ConfigHash {
			t.Fatal("compute ordering is not deterministic")
		}
	}
}

func TestPublicJSONHasNoContributorOrPrivateData(t *testing.T) {
	aggs, err := Compute(sampleEvents())
	if err != nil {
		t.Fatal(err)
	}
	body, err := PublicJSON(aggs)
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{"alice", "bob", "inputs-private", "baserom", "ghp_"} {
		if strings.Contains(string(body), bad) {
			t.Fatalf("public metrics leaked %q: %s", bad, body)
		}
	}
	var decoded []Aggregate
	if err := json.Unmarshal(body, &decoded); err != nil {
		t.Fatalf("public metrics not valid JSON: %v", err)
	}
}

func TestFilterPriorsBlocksCrossProjectAndStaleInput(t *testing.T) {
	priors := []Prior{
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "i1", Lesson: "good"},
		{ProjectID: "other", ConfigHash: "h1", InputHash: "i2", Lesson: "leak"},
		{ProjectID: "bh", ConfigHash: "h1", InputHash: "", Lesson: "stale"},
		{ProjectID: "bh", ConfigHash: "h2", InputHash: "i3", Lesson: "old-config"},
	}
	got := FilterPriors(priors, "bh", "h1")
	if len(got) != 1 || got[0].Lesson != "good" {
		t.Fatalf("FilterPriors = %+v", got)
	}
}

func TestComputeRejectsUnknownKind(t *testing.T) {
	events := []Event{{ProjectID: "bh", ConfigHash: "h1", Kind: "untrusted"}}
	if _, err := Compute(events); err == nil {
		t.Fatal("unknown event kind accepted")
	}
}
