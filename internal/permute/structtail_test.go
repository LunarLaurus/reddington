package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

func structFile(t *testing.T, head, body string) *change {
	t.Helper()
	f, err := csrc.Parse(head + "\nint f(int a)\n{\n" + body + "\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	return &change{f: f, r: &every{}}
}

func TestAnUnusedLastFieldOfALocalStructureIsTakenOff(t *testing.T) {
	c := structFile(t, "struct S { int f0; int unk4; };\nvoid g(S *);", "S s; s.f0 = a; g(&s); return s.f0;")
	if !structTail(c) {
		t.Fatal("no change")
	}
	if out := c.f.String(); strings.Contains(out, "unk4") || !strings.Contains(out, "f0") {
		t.Errorf("got:\n%s", out)
	}
}

func TestAFieldThatCountsStaysOnItsStructure(t *testing.T) {
	for name, w := range map[string][2]string{
		"used":        {"struct S { int f0; int unk4; };", "S s; s.unk4 = a; return s.unk4;"},
		"named":       {"struct S { int f0; int size; };", "S s; s.f0 = a; return s.f0;"},
		"only one":    {"struct S { int unk0; };", "S s; return a;"},
		"not a local": {"struct S { int f0; int unk4; };\nextern S g;", "return g.f0;"},
	} {
		c := structFile(t, w[0], w[1])
		if structTail(c) {
			t.Errorf("%s changed:\n%s", name, c.f.String())
		}
	}
}
