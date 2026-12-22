// Package bh implements the Body Harvest generator adapters.
//
// Every rewrite here is a candidate producer only: a compile-and-compare gate
// under the pinned toolchain decides whether a candidate is a real match.
package bh

import "reddington/internal/engine"

// WordSize is the alignment used by the instruction-diff-like score. Body
// Harvest targets an N64 (MIPS) instruction set with 32-bit words.
const WordSize = 4

// DiffScore counts aligned 32-bit words that differ between a and b. Short
// inputs are zero-padded to the longer length, so a trailing run of zero bytes
// does not count as a difference. The score is symmetric and never negative;
// smaller means closer to the base.
func DiffScore(a, b []byte) int {
	words := (len(a) + WordSize - 1) / WordSize
	if n := (len(b) + WordSize - 1) / WordSize; n > words {
		words = n
	}
	score := 0
	for i := 0; i < words; i++ {
		var wa, wb uint32
		for j := 0; j < WordSize; j++ {
			at := i*WordSize + j
			if at < len(a) {
				wa |= uint32(a[at]) << (8 * uint(j))
			}
			if at < len(b) {
				wb |= uint32(b[at]) << (8 * uint(j))
			}
		}
		if wa != wb {
			score++
		}
	}
	return score
}

// TieBreak orders two byte slices deterministically: byte-lexicographic first,
// then shorter length first. It returns -1, 0 or 1 and is antisymmetric.
func TieBreak(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	if len(a) < len(b) {
		return -1
	}
	if len(a) > len(b) {
		return 1
	}
	return 0
}

// Better reports whether x is strictly closer to base than y. A lower diff
// score wins; equal scores are resolved by TieBreak so the ordering never
// depends on map iteration or arrival order.
func Better(base, x, y []byte) bool {
	dx, dy := DiffScore(base, x), DiffScore(base, y)
	if dx != dy {
		return dx < dy
	}
	return TieBreak(x, y) < 0
}

// ScoreOutcome wraps a diff score in the shared engine.Outcome contract.
func ScoreOutcome(key, name string, base, candidate []byte) engine.Outcome {
	return engine.Outcome{
		Key:     key,
		Name:    name,
		Outcome: "scored",
		Score:   DiffScore(base, candidate),
	}
}
