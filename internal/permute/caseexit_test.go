package permute

import (
	"strings"
	"testing"
)

func TestACaseLeavesByTheStatementBehindTheSwitch(t *testing.T) {
	c := structFile(t, "void g(int);", "switch (a) { case 1: g(1); break; } goto out; out: return 0;")
	if !caseExit(c) {
		t.Fatal("no change")
	}
	if out := c.f.String(); strings.Contains(out, "break") || strings.Count(out, "goto out;") != 2 {
		t.Errorf("got:\n%s", out)
	}
}

func TestACaseLeavesByBreakAgain(t *testing.T) {
	c := structFile(t, "void g(int);", "switch (a) { case 1: g(1); return 0; } return 0;")
	if !caseExit(c) {
		t.Fatal("no change")
	}
	if out := c.f.String(); !strings.Contains(out, "break;") {
		t.Errorf("got:\n%s", out)
	}
}

func TestACaseExitThatWouldChangeTheMeaningStays(t *testing.T) {
	for name, body := range map[string]string{
		"nothing to say": "switch (a) { case 1: g(1); break; } g(2); return 0;",
		"a call":         "switch (a) { case 1: break; } return f(a);",
		"a loop's break": "switch (a) { case 1: for (;;) { break; } } goto out; out: return 0;",
		"another value":  "switch (a) { case 1: return 1; } return 0;",
		"another label":  "switch (a) { case 1: goto two; } goto out; two: g(2); out: return 0;",
	} {
		c := structFile(t, "void g(int);", body)
		if caseExit(c) {
			t.Errorf("%s changed:\n%s", name, c.f.String())
		}
	}
}
