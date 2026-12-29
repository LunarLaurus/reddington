package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// ternaried parses a function, applies arms-to-ternary once and returns the text and whether it changed anything.
func ternaried(t *testing.T, body string) (string, bool) {
	t.Helper()
	f, err := csrc.Parse("void f(int a, int p)\n{\n" + body + "\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	changed := armsToTernary(&change{f: f})
	return f.String(), changed
}

func TestTwoWaysThatDifferInOneArgumentAreOneCall(t *testing.T) {
	got, changed := ternaried(t, "if (a) { g(a + 4); h(); return; } g(0); h();")
	if !changed || !strings.Contains(got, "g(a ? a + 4 : 0);") || strings.Contains(got, "if") || strings.Contains(got, "return") {
		t.Errorf("changed %v:\n%s", changed, got)
	}
}

func TestTwoArmsOfAnIfThatDifferInOneValueAreOneStatementAnywhere(t *testing.T) {
	got, changed := ternaried(t, "while (p) { if (a) { g(1); } else { g(2); } p = p - 1; }")
	if !changed || !strings.Contains(got, "g(a ? 1 : 2);") {
		t.Errorf("changed %v:\n%s", changed, got)
	}
}

func TestAStatementThatDiffersInManyPlacesIsOneConditionalExpression(t *testing.T) {
	got, changed := ternaried(t, "if (a) { g(1, 2); return; } g(3, 4);")
	if !changed || !strings.Contains(got, "a ? g(1, 2) : g(3, 4);") {
		t.Errorf("changed %v:\n%s", changed, got)
	}
}

func TestWhatIsCalledAndWhatIsAssignedToAreNotChosenByTheCondition(t *testing.T) {
	got, changed := ternaried(t, "if (a) { g(1); return; } h(1);")
	if !changed || !strings.Contains(got, "a ? g(1) : h(1);") {
		t.Errorf("a callee: changed %v:\n%s", changed, got)
	}
	got, changed = ternaried(t, "if (a) { p = 1; return; } a = 1;")
	if !changed || !strings.Contains(got, "a ? p = 1 : (a = 1);") {
		t.Errorf("an assignment: changed %v:\n%s", changed, got)
	}
}

func TestAReturnWithAValueIsKeptWhenTheArmsEndInOne(t *testing.T) {
	got, changed := ternaried(t, "if (a) { g(1); return; } g(2);")
	if !changed || !strings.Contains(got, "g(a ? 1 : 2);") {
		t.Errorf("changed %v:\n%s", changed, got)
	}
	f, err := csrc.Parse("int f(int a)\n{\n if (a) { g(1); return 5; } g(2); return 5;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if !armsToTernary(&change{f: f}) || !strings.Contains(f.String(), "g(a ? 1 : 2);") || !strings.Contains(f.String(), "return 5;") {
		t.Errorf("%s", f)
	}
}

func TestAFunctionThatGivesAValueBackIsNotTakenForOneThatDoesNot(t *testing.T) {
	// The first arm returns 5 and the rest of the function falls off its end: nothing says the two are one statement.
	f, err := csrc.Parse("int f(int a)\n{\n if (a) { g(1); return 5; } g(2);\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	if armsToTernary(&change{f: f}) {
		t.Errorf("changed:\n%s", f)
	}
}

func TestTheRewriteLeavesAlonewhatItWouldChange(t *testing.T) {
	cases := map[string]string{
		// The end of a loop's list is not the end of the function: the first arm leaves, the merged one would go on.
		"nested list that goes on": "while (p) { if (a) { g(1); return; } g(2); } h();",
		// h() runs before the condition is read in the merged form, and may change what it reads.
		"the first statement is shared": "if (a) { h(); g(1); return; } h(); g(2);",
		"the condition calls":           "if (k()) { g(1); return; } g(2);",
		"the condition assigns":         "if (a = p) { g(1); return; } g(2);",
		"the condition steps":           "if (a++) { g(1); return; } g(2);",
		"the condition steps first":     "if (++a) { g(1); return; } g(2);",
		"a call inside the condition":   "if (a + k()) { g(1); return; } g(2);",
		"two statements differ":         "if (a) { g(1); h(2); return; } g(3); h(4);",
		"the arms are alike":            "if (a) { g(1); return; } g(1);",
	}
	for name, body := range cases {
		if got, changed := ternaried(t, body); changed {
			t.Errorf("%s: changed:\n%s", name, got)
		}
	}
}
