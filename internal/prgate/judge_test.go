package prgate

import (
	"testing"
	"time"
)

func row(verdict, distance string) *Row {
	return &Row{Name: "f", Verdict: verdict, Distance: distance, Size: 16}
}

const (
	near = "order=1 size=0 slots=0 regs_local=0 regs_eval=0 bytes=900"
	far  = "order=2 size=0 slots=0 regs_local=0 regs_eval=0 bytes=1"
)

func TestJudge(t *testing.T) {
	masked := func(r *Row, masked, resolved int) *Row {
		r.Masked, r.Resolved = masked, resolved
		return r
	}
	cases := []struct {
		name  string
		claim Claim
		want  Outcome
	}{
		{"first score", Claim{HeadState: stateOpen, Head: row(verdictDifferent, far), Changed: true}, OutcomeGain},
		{"a lower lane decides before a total", Claim{BaseState: stateOpen, HeadState: stateOpen,
			Base: row(verdictDifferent, far), Head: row(verdictDifferent, near), Changed: true}, OutcomeGain},
		{"worse", Claim{BaseState: stateOpen, HeadState: stateOpen, Base: row(verdictDifferent, near),
			Head: row(verdictDifferent, far), Changed: true}, OutcomeRefused},
		{"equal", Claim{BaseState: stateOpen, HeadState: stateOpen, Base: row(verdictDifferent, near),
			Head: row(verdictDifferent, near), Changed: true}, OutcomeSame},
		{"equal score, fewer masked bytes", Claim{BaseState: stateOpen, HeadState: stateOpen,
			Base: masked(row(verdictDifferent, near), 8, 0), Head: masked(row(verdictDifferent, near), 4, 0), Changed: true}, OutcomeGain},
		{"equal score, more resolved", Claim{BaseState: stateOpen, HeadState: stateOpen,
			Base: masked(row(verdictDifferent, near), 4, 1), Head: masked(row(verdictDifferent, near), 4, 2), Changed: true}, OutcomeGain},
		{"matched", Claim{BaseState: stateOpen, HeadState: stateMatch, Base: row(verdictDifferent, near),
			Head: row(verdictSame, ""), Changed: true}, OutcomeGain},
		{"MATCH header that is not SAME", Claim{HeadState: stateMatch, Head: row(verdictDifferent, near), Changed: true}, OutcomeRefused},
		{"lost match", Claim{BaseState: stateMatch, HeadState: stateOpen, Base: row(verdictSame, ""),
			Head: row(verdictDifferent, near), Changed: true}, OutcomeRefused},
		{"lost match through a header file", Claim{BaseState: stateMatch, HeadState: stateMatch, Base: row(verdictSame, ""),
			Head: row(verdictDifferent, near)}, OutcomeRefused},
		{"broken on the base branch already and untouched", Claim{BaseState: stateMatch, HeadState: stateMatch,
			Base: row("COMPILE-FAILED", ""), Head: row("COMPILE-FAILED", "")}, OutcomeSame},
		{"does not compile", Claim{HeadState: stateOpen, Head: row("COMPILE-FAILED", ""), Changed: true}, OutcomeRefused},
		{"forbidden form", Claim{HeadState: stateOpen, Head: row("REFUSED", ""), Changed: true}, OutcomeRefused},
		{"header removed", Claim{BaseState: stateOpen, Base: row(verdictDifferent, near)}, OutcomeRefused},
		{"turned into a stub", Claim{BaseState: stateOpen, HeadState: stateStub}, OutcomeRefused},
		{"new stub", Claim{HeadState: stateStub, Changed: true}, OutcomeSame},
		{"no answer", Claim{HeadState: stateOpen, Changed: true}, OutcomeRefused},
	}
	for _, c := range cases {
		if got := Judge(c.claim, LaneScorer{}); got.Outcome != c.want {
			t.Errorf("%s: outcome %d (%s), want %d", c.name, got.Outcome, got.Why, c.want)
		}
	}
}

func TestDecide(t *testing.T) {
	gain := Claim{HeadState: stateOpen, Head: row(verdictDifferent, near), Changed: true}
	bad := Claim{HeadState: stateMatch, Head: row(verdictDifferent, near), Changed: true}
	stub := Claim{HeadState: stateStub, Changed: true}
	if d := Decide([]Claim{gain, stub}, LaneScorer{}); !d.Passed {
		t.Error("a gain beside a new stub must pass")
	}
	if d := Decide([]Claim{gain, bad}, LaneScorer{}); d.Passed || d.NeedsOperator {
		t.Error("one refusal must stop the pull request")
	}
	if d := Decide([]Claim{stub}, LaneScorer{}); d.Passed || !d.NeedsOperator {
		t.Error("stubs alone gain nothing")
	}
}

func TestDailyLimit(t *testing.T) {
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	a := &Author{}
	if !a.Admit([]string{"1", "2", "3", "4", "5"}, now) {
		t.Fatal("five must be admitted")
	}
	if !a.Admit([]string{"1", "2"}, now) {
		t.Error("work already counted is free")
	}
	if a.Admit([]string{"6"}, now) {
		t.Error("a sixth must be refused")
	}
	if !a.Admit([]string{"6"}, now.Add(24*time.Hour)) {
		t.Error("the next day starts again")
	}
	a.Verified = map[string]int{"0x1": 1024, "0x2": 1100}
	if a.Limit() != 15 {
		t.Errorf("limit %d after 2 KB, want 15", a.Limit())
	}
	a.Verified["0x3"] = 1 << 20
	if a.Limit() != dailyMost {
		t.Errorf("limit %d, want the cap", a.Limit())
	}
}
