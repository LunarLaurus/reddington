package permute

import (
	"math/rand"
	"strings"
	"testing"

	"reddington/internal/csrc"
)

func TestSimplify(t *testing.T) {
	f, err := csrc.Parse("void f(int *p, int a)\n{\n    p[0 + 0 * 0] = a + 0;\n    p[1] = 0 + a * 1 - 0;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	g, changed := Simplify(f)
	out := g.String()
	if !changed || !strings.Contains(out, "p[0] = a;") || !strings.Contains(out, "p[1] = a;") {
		t.Fatalf("changed=%v:\n%s", changed, out)
	}
	if _, changed := Simplify(g); changed {
		t.Error("a simplified file was simplified again")
	}
}

// A name in the list of rewrites that keep the meaning must be a rewrite the table has: a misspelt name would leave one out.
func TestEveryRewriteThatKeepsTheMeaningIsInTheTable(t *testing.T) {
	have := map[string]bool{}
	for _, w := range table {
		if w.tree != nil {
			have[w.name] = true
		}
	}
	for name := range keeping {
		if !have[name] {
			t.Errorf("%s keeps the meaning but the table has no tree rewrite of that name", name)
		}
	}
}

const keepDraft = "int f(int a, int b)\n{\n    int v0;\n    if (a < 5) {\n        g(b);\n    } else {\n        h(a);\n    }\n" +
	"    v0 = a ? b : 0;\n    b = b + 1;\n    return v0;\n}\n"

// With --keep-meaning the random search makes no rewrite outside the list, and without it the search does.
func TestARandomSearchThatKeepsTheMeaningMakesOnlyThoseRewrites(t *testing.T) {
	f, err := csrc.Parse(keepDraft)
	if err != nil {
		t.Fatal(err)
	}
	outside, inside := 0, 0
	for seed := int64(0); seed < 200; seed++ {
		_, kept := mutate(f, nil, rand.New(rand.NewSource(seed)), true)
		if kept != "" && !keeping[kept] {
			t.Fatalf("seed %d made %s, which may change the meaning", seed, kept)
		}
		if kept != "" {
			inside++
		}
		if _, free := mutate(f, nil, rand.New(rand.NewSource(seed)), false); free != "" && !keeping[free] {
			outside++
		}
	}
	if inside == 0 {
		t.Error("no seed made any rewrite that keeps the meaning")
	}
	if outside == 0 {
		t.Error("the unrestricted search never left the list, so the check above proves nothing")
	}
}

// Making every change in order is restricted the same way.
func TestEveryChangeInOrderThatKeepsTheMeaningIsFromTheList(t *testing.T) {
	f, err := csrc.Parse(keepDraft)
	if err != nil {
		t.Fatal(err)
	}
	e := entry{text: f.String(), file: f}
	free := allChanges(e, map[string]bool{}, false)
	kept := allChanges(e, map[string]bool{}, true)
	if len(kept) == 0 || len(kept) >= len(free) {
		t.Fatalf("%d changes that keep the meaning, %d without the limit", len(kept), len(free))
	}
	for _, c := range kept {
		for _, name := range c.by {
			if !keeping[name] {
				t.Errorf("%s may change the meaning", name)
			}
		}
	}
}
