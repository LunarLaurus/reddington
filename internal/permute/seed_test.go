package permute

import (
	"math/rand"
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// splitOnly is near only when no condition of the text joins two tests.
type splitOnly struct{ text string }

func (s splitOnly) Same() bool             { return !strings.Contains(s.text, "||") }
func (s splitOnly) Distance() float64      { return float64(strings.Count(s.text, "||")) }
func (s splitOnly) Wrong() map[int]float64 { return nil }

func TestSplitEveryOrSplitsOnlyATestWhoseArmLeavesAlone(t *testing.T) {
	cases := map[string]struct {
		body  string
		split bool
	}{
		"an arm that returns":       {"if (a || p) { return 1; } return 0;", true},
		"three tests":               {"if (a || p || a) { return 1; } return 0;", true},
		"an arm that falls on":      {"if (a || p) { a = 2; } return 0;", false},
		"an else":                   {"if (a || p) { return 1; } else { a = 3; } return 0;", false},
		"two statements in an arm":  {"if (a || p) { a = 2; return 1; } return 0;", false},
		"a leaving statement first": {"if (a || p) { return 1; a = 2; } return 0;", false},
		"a loop, not an if":         {"while (a || p) { return 1; } return 0;", false},
		"an and":                    {"if (a && p) { return 1; } return 0;", false},
		"a plain test":              {"if (a) { return 1; } return 0;", false},
	}
	for name, c := range cases {
		f := parsed(t, head+"int fn_00401000(int a, S1 *p) { "+c.body+" }")
		x := &change{f: f, r: rand.New(rand.NewSource(1))}
		if got := splitEveryOr(x); got != c.split {
			t.Errorf("%s: split %v, want %v", name, got, c.split)
		}
		if c.split && strings.Contains(x.f.String(), "||") {
			t.Errorf("%s: a || is left\n%s", name, x.f)
		}
	}
	// Three tests make three arms: every || went, each arm a copy.
	x := &change{f: parsed(t, head+"int fn_00401000(int a, S1 *p) { if (a || p || a) { return 1; } return 0; }"),
		r: rand.New(rand.NewSource(1))}
	splitEveryOr(x)
	if n := strings.Count(x.f.String(), "return 1;"); n != 3 {
		t.Errorf("%d arms\n%s", n, x.f)
	}
}

func TestSearchTriesEveryJoinedTestSplitBeforeItGuesses(t *testing.T) {
	f, err := csrc.Parse("int f(int x, int y)\n{\n\tif (x < 0 || x > 63 || y < 0 || y > 31)\n\t\treturn 0;\n\treturn 1;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	compile := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for i, text := range texts {
			code := splitOnly{text}
			out[i] = Compiled{Index: i, Code: code, Equal: code.Same}
		}
		return out, nil
	}
	res, err := Search(Options{Seed: 1, Tries: 1, Batch: 4, Furthest: 100}, []*csrc.File{f}, compile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Found || res.Tried > 2 || strings.Count(res.Source, "return 0;") != 4 {
		t.Errorf("found %v after %d spellings:\n%s", res.Found, res.Tried, res.Source)
	}
}
