// Package prgate answers a decomp project's pull requests: it refuses what a contributor may not change, gates the
// touched functions of the base branch and of the head in a container that has no network and no token, and says whether
// the head gains anything and loses nothing.
package prgate

import "reddington/internal/adapters/x86/gate"

// Row is the gate's answer for one function, as `regress --json` reports it. It holds words, counts and positions only;
// the report's free text is not read.
type Row struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Size      int    `json:"size"`
	Verdict   string `json:"verdict"`
	Resolved  int    `json:"resolved"`
	Masked    int    `json:"masked"`
	FirstDiff *int   `json:"first_diff"`
	Distance  string `json:"distance"`
}

// The verdict words of the gate.
const (
	verdictSame      = "SAME"
	verdictMoved     = "SAME-MOVED"
	verdictDifferent = "DIFFERENT"
)

// Scorer ranks the answers of two sources of one function. It is the seam for the score: lanes are compared in rank
// order, and another set of lanes replaces the Scorer, not the judge.
type Scorer interface {
	// Scored says whether the answer carries a score at all. A source that does not compile or is refused has none.
	Scored(Row) bool
	// Compare is positive when a is closer to the target than b, negative when further and zero when equal.
	Compare(a, b Row) int
}

// LaneScorer compares the gate's six DISTANCE lanes in rank order, and on a tie prefers fewer masked bytes, then more
// resolved references. No total is ever formed.
type LaneScorer struct{}

// Scored implements Scorer.
func (LaneScorer) Scored(r Row) bool {
	_, ok := lanes(r)
	return ok
}

// Compare implements Scorer.
func (LaneScorer) Compare(a, b Row) int {
	la, _ := lanes(a)
	lb, _ := lanes(b)
	for i := range la {
		if la[i] != lb[i] {
			return sign(lb[i] - la[i])
		}
	}
	if a.Masked != b.Masked {
		return sign(b.Masked - a.Masked)
	}
	return sign(a.Resolved - b.Resolved)
}

// lanes is the answer as numbers, the lower the closer: a first lane for the kind of verdict, then the six of DISTANCE.
func lanes(r Row) ([7]int, bool) {
	switch r.Verdict {
	case verdictSame:
		return [7]int{}, true
	case verdictMoved:
		return [7]int{1}, true
	case verdictDifferent:
		d, ok := gate.ParseDistance("DISTANCE " + r.Distance)
		if !ok {
			return [7]int{}, false
		}
		return [7]int{2, d.Order, d.Size, d.Slots, d.RegsLocal, d.RegsEval, d.Bytes}, true
	}
	return [7]int{}, false
}

func sign(n int) int {
	switch {
	case n > 0:
		return 1
	case n < 0:
		return -1
	}
	return 0
}
