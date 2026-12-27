package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// coded is text whose code is looked up: spellings may share one.
type coded struct {
	text
	key string
}

func (c coded) Key() string  { return c.key }
func (c coded) Left() string { return "what is left" }

func TestShakeFindsTheChangeThatChanceMisses(t *testing.T) {
	src := "int f(int a, int b) {"
	for i := 0; i < 12; i++ {
		src += " a = a + b;"
	}
	draft := parsed(t, src+" b = a * 9; return b; }")
	want := strings.Replace(draft.String(), "b = a * 9", "b = 9 * a", 1)
	try := func(shake int, near float64) Result {
		n := 0
		r, err := Search(Options{Seed: 1, Tries: 1, Batch: 1, Furthest: 100, Shake: shake, Close: near, Loose: 4}, []*csrc.File{draft}, fakeCompile(lines(want), want, &n))
		if err != nil || r.Tried != n {
			t.Fatalf("%v, %d compiled, %d counted", err, n, r.Tried)
		}
		return r
	}
	if r := try(0, 100); r.Found {
		t.Fatal("chance found it: the test shows nothing")
	}
	if r := try(2000, 100); !r.Found || !r.Shaken || r.Source != want {
		t.Errorf("not found by making every change: %+v", r)
	}
	if r := try(2000, 1); r.Found {
		t.Error("a draft that is not near was shaken")
	}
}

func TestShakeGoesOnFromASpellingWithTheSameCode(t *testing.T) {
	// b is made of a and compiles to the same code; only b leads to c
	f := &front{at: map[string][]entry{}, done: map[string]int{}, drafts: map[string]bool{"far": true}}
	for _, e := range []entry{{text: "a", key: "one", far: 1}, {text: "b", key: "one", far: 1}, {text: "c", key: "two", far: 3}, {text: "d", key: "far", far: 90}, {text: "e", key: "lost", far: 80}} {
		f.add(e)
	}
	got := ""
	for {
		e, ok := f.next(5)
		if !ok {
			break
		}
		got += e.text
	}
	if got != "acdb" { // each code once, a draft however far off, then the second spelling of a code
		t.Errorf("order %s, want acdb", got)
	}
}

func TestASearchSaysWhatIsLeftAndSetsNames(t *testing.T) {
	draft := parsed(t, "int fn_e0000000(int);\nint f(int a) { return fn_e0000000(a); }")
	want := strings.ReplaceAll(draft.String(), "e0000000", "00401000")
	compile := func(fixed bool) Compile {
		return func(texts []string) ([]Compiled, error) {
			out := make([]Compiled, len(texts))
			for i, s := range texts {
				same := strings.ReplaceAll(s, "e0000000", "00401000") == want
				m := lines(want)
				if !same {
					m = lines("{\nno\nsuch\n}")
				}
				out[i] = Compiled{Index: i, Code: coded{text{m, lines(want)}, s}, Equal: func() bool { return s == want }}
				if fixed {
					out[i].Fixed = func() []string { return []string{strings.ReplaceAll(s, "e0000000", "00401000")} }
				}
			}
			return out, nil
		}
	}
	o := Options{Seed: 1, Tries: 4, Batch: 4, Furthest: 100}
	if r, err := Search(o, []*csrc.File{draft}, compile(false)); err != nil || r.Found || r.Left != "what is left" {
		t.Errorf("%+v, %v", r, err)
	}
	if r, err := Search(o, []*csrc.File{draft}, compile(true)); err != nil || !r.Found || r.Source != want {
		t.Errorf("the name was not set: %+v, %v", r, err)
	}
}

func TestADroppedStatementCostsWhatItsCodeWas(t *testing.T) {
	draft := parsed(t, "extern int g_1;\nextern int g_2;\nextern int g_3;\nvoid f(int a) { g_1 = a; g_2 = a; g_3 = a; }")
	compile := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for i, s := range texts {
			far := 4 * float64(strings.Count(s, ";")) // a statement less always looks nearer
			out[i] = Compiled{Index: i, Code: flat4{far, s}, Equal: func() bool { return false }}
		}
		return out, nil
	}
	saw := 0
	for seed := int64(1); seed <= 12; seed++ {
		r, err := Search(Options{Seed: seed, Tries: 60, Batch: 10, Furthest: 100}, []*csrc.File{draft}, compile)
		if err != nil {
			t.Fatal(err)
		}
		if r.Rewrites["drop-statement"].Kept == 0 {
			continue // other rewrites made it shorter
		}
		saw++
		if n := float64(4 * strings.Count(r.Source, ";")); r.Best < n+dropped-0.1 {
			t.Errorf("%s\nis at %.1f, and its code alone at %.1f", r.Source, r.Best, n)
		}
	}
	if saw == 0 {
		t.Error("no search dropped a statement: the test shows nothing")
	}
}

type flat4 struct {
	far float64
	key string
}

func (f flat4) Same() bool           { return false }
func (f flat4) Distance() float64    { return f.far }
func (flat4) Wrong() map[int]float64 { return nil }
func (f flat4) Key() string          { return f.key }
