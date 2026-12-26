package permute

import (
	"math/rand"
	"testing"
)

func TestTwoVariablesAreTogetherWhereBothAreStillRead(t *testing.T) {
	for name, c := range map[string]struct {
		body string
		want bool // of v0 and v1
	}{
		"one after the other":          {"int v0; int v1; v0 = a; v1 = v0; return v1;", false},
		"the copy is changed":          {"int v0; int v1; v0 = a; v1 = v0; v1 += 1; return v1 + v0;", true},
		"a list walked with its last":  {"S1 *v0; S1 *v1; v0 = p; v1 = v0->f0; while (v1) { v0 = v1; v1 = v0->f0; } v0->f4 = 1; return 0;", true},
		"a list walked alone":          {"S1 *v0; S1 *v1; v0 = p; while (v0) { v1 = v0->f0; v0 = v1; } return 0;", false},
		"round a goto":                 {"int v0; int v1; v0 = a; L: v1 = v0 - 1; if (v1) { v0 = v1; goto L; } return v0;", true},
		"on one side only":             {"int v0; int v1; if (a) { v0 = 1; return v0; } v1 = 2; return v1;", false},
		"its address is taken":         {"int v0; int v1; v0 = a; fn_00402000((int)&v0); v1 = 2; return v1;", true},
		"written behind a condition":   {"int v0; int v1; v0 = 1; if (a && (v0 = a)) { a = 2; } v1 = 3; return v1;", false},
		"kept over such a write":       {"int v0; int v1; v0 = 1; v1 = 2; if (a && (v0 = a)) { a = 2; } return v0 + v1;", true},
		"in a do while":                {"int v0; int v1; v0 = a; do { v1 = v0; v0 -= 1; } while (v1 > 3); return 0;", true},
		"in the step of a for":         {"int v0; int v1; v1 = 0; for (v0 = a; v0; v0--) { v1 += v0; } return v1;", true},
		"different cases of a switch":  {"int v0; int v1; switch (a) { case 1: v0 = 1; return v0; case 2: v1 = 2; return v1; } return 0;", false},
		"from one case into the other": {"int v0; int v1; v1 = 5; switch (a) { case 1: v0 = 1; case 2: v0 += v1; } return v0;", true},
	} {
		f := parsed(t, head+"int S1::fn_00401000(S1 *p, int a)\n{\n"+c.body+"\n}\n")
		if got := (&change{f: f}).together()("v0", "v1"); got != c.want {
			t.Errorf("%s: together %v", name, got)
		}
	}
}

func TestMergingCopiesKeepsWhatAListWalkNeeds(t *testing.T) {
	f := parsed(t, head+"void fn_00401000(S1 *p)\n{\nS1 *v0; S1 *v1; v0 = p->f0; v1 = v0->f0; if (v1 != p) { do { v0 = v1; v1 = v0->f0; } while (v1 != p); } v0->f0 = p->f0;\n}\n")
	before := f.String()
	if c := (&change{f: f, r: rand.New(rand.NewSource(1))}); mergeCopies(c) {
		t.Errorf("merged into\n%s\nfrom\n%s", c.f, before)
	}
}
