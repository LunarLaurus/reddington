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

// wanted is near only when the text holds every one of the pieces.
type wanted struct {
	text   string
	pieces []string
}

func (w wanted) Distance() float64 {
	missing := 0
	for _, p := range w.pieces {
		if !strings.Contains(w.text, p) {
			missing++
		}
	}
	return float64(missing)
}
func (w wanted) Same() bool             { return w.Distance() == 0 }
func (w wanted) Wrong() map[int]float64 { return nil }

func TestSearchFirstUndoesWhatADecompilerWrites(t *testing.T) {
	f, err := csrc.Parse("void f(int x)\n{\n\tint v;\n\tv = mode;\n\tif (v == 1) {\n\t\ta();\n\t}\n\telse if (v == 2) {\n\t\tb();\n\t}\n" +
		"\telse if (v == 3) {\n\t\tc();\n\t}\n\tif ((char)x != '\\0') {\n\t\td();\n\t}\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	compile := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for i, text := range texts {
			code := wanted{text, []string{"switch (mode)", "case 3:", "(x & 0xff) != 0"}}
			out[i] = Compiled{Index: i, Code: code, Equal: code.Same}
		}
		return out, nil
	}
	res, err := Search(Options{Seed: 1, Tries: 1, Batch: 8, Furthest: 100}, []*csrc.File{f}, compile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Found || res.Tried > 8 || strings.Contains(res.Source, "int v;") {
		t.Errorf("found %v after %d spellings:\n%s", res.Found, res.Tried, res.Source)
	}
}

// A compiler merges the equal ends of two cases, which reads back as one falling into the other.
func TestSearchWritesOutACaseThatFallsIntoTheNext(t *testing.T) {
	f, err := csrc.Parse("void f(int x)\n{\n\tswitch (x) {\n\tcase 0:\n\t\ta();\n\tcase 2:\n\t\tb();\n\t\tbreak;\n\tcase 1:\n\t\tc();\n\t\tbreak;\n\t}\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	compile := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for i, text := range texts {
			both := 1.0
			if strings.Count(text, "b();") == 2 && strings.Count(text, "break;") == 3 {
				both = 0
			}
			code := distance(both)
			out[i] = Compiled{Index: i, Code: code, Equal: code.Same}
		}
		return out, nil
	}
	res, err := Search(Options{Seed: 1, Tries: 1, Batch: 8, Furthest: 100}, []*csrc.File{f}, compile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Found || res.Tried > 4 {
		t.Errorf("found %v after %d spellings:\n%s", res.Found, res.Tried, res.Source)
	}
}

// distance is a code that far from the program.
type distance float64

func (d distance) Distance() float64      { return float64(d) }
func (d distance) Same() bool             { return d == 0 }
func (d distance) Wrong() map[int]float64 { return nil }

// Which of two locals keeps the smaller value is the source's choice, and the registers follow it.
func TestSearchTriesKeepingTheSmallerOfTwoLocalsInTheOtherOne(t *testing.T) {
	f, err := csrc.Parse("int f(int n)\n{\n\tint a;\n\tint b;\n\ta = g(n);\n\tb = g(n);\n\tif (b <= a) {\n\t\ta = b;\n\t}\n\treturn -a;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	compile := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for i, text := range texts {
			far := 1.0
			if strings.Contains(text, "a < b") && strings.Contains(text, "b = a;") && strings.Contains(text, "return -b;") {
				far = 0
			}
			code := distance(far)
			out[i] = Compiled{Index: i, Code: code, Equal: code.Same}
		}
		return out, nil
	}
	res, err := Search(Options{Seed: 1, Tries: 1, Batch: 8, Furthest: 100}, []*csrc.File{f}, compile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Found || res.Tried > 4 {
		t.Errorf("found %v after %d spellings:\n%s", res.Found, res.Tried, res.Source)
	}
}

// The other local still holds its own value when it is read further on.
func TestTheKeeperStaysWhenTheOtherLocalIsReadLater(t *testing.T) {
	for _, body := range []string{
		"\tif (b < a) {\n\t\ta = b;\n\t}\n\treturn a + b;\n",
		"\twhile (n) {\n\t\tif (b < a) {\n\t\t\ta = b;\n\t\t}\n\t}\n\treturn a;\n",
	} {
		f, err := csrc.Parse("int f(int n)\n{\n\tint a;\n\tint b;\n" + body + "}\n")
		if err != nil {
			t.Fatal(err)
		}
		if everyOtherKeeper(&change{f: f}) {
			t.Errorf("rewrote %q", body)
		}
	}
}

// One statement with a choice inside and the same statement in each arm of an if compile differently.
func TestSearchTriesAChoiceInsideAStatementAsAnIfAndElse(t *testing.T) {
	f, err := csrc.Parse("void f(int k)\n{\n\tp = tab[(k & 4) ? hot : cold];\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	compile := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for i, text := range texts {
			far := 1.0
			if strings.Contains(text, "p = tab[hot];") && strings.Contains(text, "p = tab[cold];") {
				far = 0
			}
			code := distance(far)
			out[i] = Compiled{Index: i, Code: code, Equal: code.Same}
		}
		return out, nil
	}
	res, err := Search(Options{Seed: 1, Tries: 1, Batch: 8, Furthest: 100}, []*csrc.File{f}, compile)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Found || res.Tried > 4 {
		t.Errorf("found %v after %d spellings:\n%s", res.Found, res.Tried, res.Source)
	}
}

// A call next to the choice would move to the other side of its condition.
func TestAChoiceStaysBesideACall(t *testing.T) {
	for _, body := range []string{"\tp = g() + (k ? a : b);\n", "\th(g(), k ? a : b);\n", "\tt[i++] = k ? a : b;\n"} {
		f, err := csrc.Parse("void f(int k)\n{\n" + body + "}\n")
		if err != nil {
			t.Fatal(err)
		}
		if everyChoiceOut(&change{f: f}) {
			t.Errorf("rewrote %q", body)
		}
	}
}

// A parameter that is only ever read shifted was shifted in place by whoever wrote the function.
func TestAParameterReadOnlyShiftedIsShiftedInPlace(t *testing.T) {
	f, err := csrc.Parse("void f(int x, int y)\n{\n\tint n;\n\tif (t[x >> 1][y >> 1] <= n) {\n\t\tt[x >> 1][y >> 1] = n;\n\t}\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	c := &change{f: f}
	if !everyHalving(c) {
		t.Fatal("nothing rewritten")
	}
	got := c.f.String()
	for _, want := range []string{"x >>= 1;", "y >>= 1;", "t[x][y] <= n", "t[x][y] = n;"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if strings.Index(got, "int n;") > strings.Index(got, "x >>= 1;") {
		t.Errorf("a declaration follows a statement:\n%s", got)
	}
}

// Doing it in place would change what another read of the parameter sees.
func TestAParameterAlsoReadWholeStaysAsItIs(t *testing.T) {
	for _, body := range []string{
		"\ta = x >> 1;\n\tb = x;\n",
		"\ta = x >> 1;\n\tb = x >> 2;\n",
		"\ta = (unsigned)x >> 1;\n",
		"\ta = x >> 1;\n\tx = 0;\n",
		"\tint a = x >> 1;\n\tg(a);\n",
	} {
		f, err := csrc.Parse("void f(int x)\n{\n" + body + "}\n")
		if err != nil {
			t.Fatal(err)
		}
		if c := (&change{f: f}); everyHalving(c) {
			t.Errorf("rewrote %q to %s", body, c.f.String())
		}
	}
}
