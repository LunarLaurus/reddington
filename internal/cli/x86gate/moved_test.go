package x86gate

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestAMovedFunctionIsCountedApartFromTheSameOnes(t *testing.T) {
	same := gate.Result{Verdict: gate.Verdict{Same: true, Resolved: 2}}
	moved := gate.Result{Verdict: gate.Verdict{Moved: true, Resolved: 3}}
	if w := verdictWord[classify(moved)]; w != "SAME-MOVED" {
		t.Errorf("verdict word %q", w)
	}
	s := summarize([]gate.Result{same, moved})
	if want := "2 functions: 1 SAME, 1 SAME-MOVED, 0 DIFFERENT, 0 refused, 0 compile failed, 5 resolved references, 0 masked"; s.line() != want {
		t.Errorf("summary %q, want %q", s.line(), want)
	}
	if s.exitCode() != exitMoved {
		t.Errorf("exit code %d, want %d: a SAME-MOVED that is not expected", s.exitCode(), exitMoved)
	}
	s = summarize([]gate.Result{same, moved, {}})
	if s.exitCode() != 1 {
		t.Errorf("exit code %d with a difference, want 1", s.exitCode())
	}
	// A run without the option prints what it always printed.
	if s = summarize([]gate.Result{same}); strings.Contains(s.line(), "MOVED") {
		t.Errorf("summary %q", s.line())
	}
}
