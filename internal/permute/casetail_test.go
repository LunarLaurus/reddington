package permute

import (
	"strings"
	"testing"
)

func TestAStatementBehindASwitchGoesIntoEveryCaseAndBack(t *testing.T) {
	once := "switch (a) { case 1: g(); break; case 2: h(); break; default: k(); break; } b++; return b;"
	each := "switch (a) { case 1: g(); b++; break; case 2: h(); b++; break; default: k(); b++; break; } return b;"
	for _, w := range []struct {
		from, to string
		do       func(*change) bool
	}{{once, each, sinkCaseTail}, {each, once, liftCaseTail}} {
		c := &change{f: gotoFile(t, w.from), r: &every{}}
		if !w.do(c) {
			t.Fatalf("no change to %q", w.from)
		}
		if got, want := c.f.String(), gotoFile(t, w.to).String(); got != want {
			t.Errorf("got:\n%s\nwant:\n%s", got, want)
		}
	}
}

func TestACaseThatDoesNotEndByItselfIsLeftAlone(t *testing.T) {
	for name, body := range map[string]string{
		"no default": "switch (a) { case 1: g(); break; case 2: h(); break; } b++; return b;",
		"runs on":    "switch (a) { case 1: g(); case 2: h(); break; default: k(); break; } b++; return b;",
		"early":      "switch (a) { case 1: if (b) break; g(); break; default: k(); break; } b++; return b;",
	} {
		c := &change{f: gotoFile(t, body), r: &every{}}
		if sinkCaseTail(c) {
			t.Errorf("%s changed:\n%s", name, strings.TrimSpace(c.f.String()))
		}
	}
}

func TestEachCaseOrdersTwoStepsItsOwnWay(t *testing.T) {
	from := "int x = 0; int y = 0; switch (a) { case 1: g(); x++; break; default: h(); x++; break; } y++; return x + y;"
	swapped := gotoFile(t, "int x = 0; int y = 0; switch (a) { case 1: g(); x++; y++; break; default: h(); y++; x++; break; } return x + y;").String()
	made := map[string]bool{}
	for r := (&every{}); ; {
		c := &change{f: gotoFile(t, from), r: r}
		if sinkCaseTail(c) {
			made[c.f.String()] = true
		}
		if !r.next() {
			break
		}
	}
	if !made[swapped] {
		t.Errorf("%d spellings, none is:\n%s", len(made), swapped)
	}
}
