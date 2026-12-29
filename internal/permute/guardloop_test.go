package permute

import (
	"strings"
	"testing"
)

func TestALoopsTestGoesToTheTopOfItsBodyAndBack(t *testing.T) {
	c := structFile(t, "void g(int);", "while (a) { g(a); a--; } return 0;")
	before := c.f.String()
	if !guardLoop(c) {
		t.Fatal("no change")
	}
	if out := c.f.String(); !strings.Contains(out, "while (1)") || !strings.Contains(out, "if (!a)") {
		t.Errorf("got:\n%s", out)
	}
	if !guardLoop(c) || c.f.String() != before {
		t.Errorf("not back:\n%s", c.f.String())
	}
}

func TestALoopForEverWithNoTestStays(t *testing.T) {
	c := structFile(t, "void g(int);", "while (1) { g(a); } return 0;")
	if guardLoop(c) {
		t.Errorf("changed:\n%s", c.f.String())
	}
}
