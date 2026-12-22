package bh

import (
	"testing"

	"reddington/internal/engine"
)

func TestDiffScoreCountsDifferingAlignedWords(t *testing.T) {
	cases := []struct {
		name string
		a, b []byte
		want int
	}{
		{"identical", []byte{1, 2, 3, 4}, []byte{1, 2, 3, 4}, 0},
		{"nil versus empty", nil, []byte{}, 0},
		{"one byte in word zero", []byte{1, 2, 3, 4}, []byte{9, 2, 3, 4}, 1},
		{"four bytes in one word", []byte{1, 2, 3, 4}, []byte{9, 9, 9, 9}, 1},
		{"one byte in word one", []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{1, 2, 3, 4, 5, 6, 7, 9}, 1},
		{"two differing words", []byte{1, 2, 3, 4, 5, 6, 7, 8}, []byte{0, 0, 0, 0, 0, 0, 0, 0}, 2},
		{"trailing zero word ignored", []byte{1, 2, 3, 4}, []byte{1, 2, 3, 4, 0, 0, 0, 0}, 0},
		{"short versus nonzero padding", []byte{}, []byte{0, 0, 0, 1}, 1},
		{"one byte versus zero padding", []byte{1}, []byte{1, 0, 0, 0}, 0},
		{"one byte differs", []byte{1}, []byte{2}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := DiffScore(tc.a, tc.b); got != tc.want {
				t.Fatalf("DiffScore(%v, %v) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
			if got := DiffScore(tc.b, tc.a); got != tc.want {
				t.Fatalf("DiffScore is not symmetric: (%v, %v) = %d, want %d", tc.b, tc.a, got, tc.want)
			}
		})
	}
}

func TestTieBreakIsStableAndAntisymmetric(t *testing.T) {
	cases := []struct {
		name string
		a, b []byte
		want int
	}{
		{"nil and empty tie", nil, []byte{}, 0},
		{"identical", []byte{7, 7}, []byte{7, 7}, 0},
		{"lexicographic lower", []byte{1}, []byte{2}, -1},
		{"lexicographic higher", []byte{2}, []byte{1}, 1},
		{"shorter prefix first", []byte{1}, []byte{1, 0}, -1},
		{"longer prefix last", []byte{1, 0}, []byte{1}, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := TieBreak(tc.a, tc.b); got != tc.want {
				t.Fatalf("TieBreak(%v, %v) = %d, want %d", tc.a, tc.b, got, tc.want)
			}
			if got := TieBreak(tc.b, tc.a); got != -tc.want {
				t.Fatalf("TieBreak(%v, %v) = %d, want %d", tc.b, tc.a, got, -tc.want)
			}
		})
	}
}

func TestBetterUsesScoreThenTieBreak(t *testing.T) {
	base := []byte{0, 0, 0, 0}
	oneWord := []byte{1, 0, 0, 0}
	twoWord := []byte{1, 0, 0, 0, 0, 0, 0, 1}

	if !Better(base, oneWord, twoWord) {
		t.Fatal("candidate with fewer differing words should win")
	}
	if Better(base, twoWord, oneWord) {
		t.Fatal("candidate with more differing words must not win")
	}

	// Equal scores: lexicographically smaller bytes win.
	low := []byte{0, 0, 0, 2}
	high := []byte{1, 0, 0, 0}
	if DiffScore(base, low) != DiffScore(base, high) {
		t.Fatal("tie-break fixture does not have equal scores")
	}
	if !Better(base, low, high) {
		t.Fatal("tie-break should prefer lexicographically smaller bytes")
	}
	if Better(base, high, low) {
		t.Fatal("tie-break must be antisymmetric")
	}
	if Better(base, oneWord, oneWord) || Better(base, base, base) {
		t.Fatal("identical candidates must not strictly improve on each other")
	}
}

func TestScoreOutcomeFillsContractFields(t *testing.T) {
	base := []byte{0, 0, 0, 0, 0, 0, 0, 0}
	cand := []byte{0, 0, 0, 0, 0, 0, 0, 1}
	got := ScoreOutcome("key-1", "cand-1", base, cand)
	if got.Key != "key-1" || got.Name != "cand-1" {
		t.Fatalf("identity fields = %+v", got)
	}
	if got.Outcome != "scored" {
		t.Fatalf("Outcome = %q, want %q", got.Outcome, "scored")
	}
	if got.Score != 1 {
		t.Fatalf("Score = %d, want 1", got.Score)
	}
	if got.Cached || got.BuildError || got.Regression {
		t.Fatalf("unexpected flags in %+v", got)
	}
	var _ = engine.Outcome(got)
}
