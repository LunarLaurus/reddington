package distance

import "testing"

// Code of another length is not the target's, so a search must still have somewhere to go when the instructions agree.
func TestADifferentLengthIsAStepAway(t *testing.T) {
	c := newCode()
	a := Against{Code: c, Target: c}
	if a.Distance() != 0 {
		t.Fatalf("no gap: %v", a.Distance())
	}
	near := Against{Code: c, Target: c, Gap: 2}
	far := Against{Code: c, Target: c, Gap: -7}
	if near.Distance() <= 0 || far.Distance() <= near.Distance() || !near.Same() {
		t.Errorf("near %v, far %v", near.Distance(), far.Distance())
	}
}
