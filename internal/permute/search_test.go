package permute

import (
	"errors"
	"math/rand"
	"reflect"
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// text is a stand-in for compiled code: each line of a source is an instruction, and how far two are apart is how many lines
// only one of them has.
type text struct{ have, want map[string]int }

func lines(s string) map[string]int {
	out := map[string]int{}
	for _, l := range strings.Split(s[strings.Index(s, "{")+1:], "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out[l]++
		}
	}
	return out
}

func (t text) Distance() float64 {
	n := 0
	for l, k := range t.have {
		n += max(k-t.want[l], 0)
	}
	for l, k := range t.want {
		n += max(k-t.have[l], 0)
	}
	return 4 * float64(n)
}
func (t text) Same() bool             { return t.Distance() == 0 }
func (t text) Wrong() map[int]float64 { return nil }

// fakeCompile compiles to lines. near is what it measures against, want the one source that is equal.
func fakeCompile(near map[string]int, want string, asked *int) Compile {
	return func(texts []string) ([]Compiled, error) {
		*asked += len(texts)
		out := make([]Compiled, len(texts))
		for i, s := range texts {
			out[i] = Compiled{Index: i, Code: text{lines(s), near}, Equal: func() bool { return s == want }}
		}
		return out, nil
	}
}

func TestTheSearchFindsASpellingAndRepeatsItself(t *testing.T) {
	draft := parsed(t, "extern int g_00410000;\nint f(int a) { int v0; int v1; v0 = g_00410000; v1 = v0; if (v1 == a) { goto L1; } g_00410000 = 1; L1: return v1; }")
	want := parsed(t, "extern int g_00410000;\nint f(int a) { int v0; v0 = g_00410000; if (v0 != a) { g_00410000 = 1; } return v0; }").String()
	o := Options{Seed: 3, Tries: 4000, Batch: 20, Furthest: 100}
	n, m := 0, 0
	a, err := Search(o, []*csrc.File{draft}, fakeCompile(lines(want), want, &n))
	if err != nil || !a.Found || a.Source != want {
		t.Fatalf("found %v (%v)\n%s", a.Found, err, a.Source)
	}
	b, err := Search(o, []*csrc.File{draft}, fakeCompile(lines(want), want, &m))
	if err != nil || !reflect.DeepEqual(a, b) || n != m || a.Tried != n {
		t.Errorf("a second run gave %+v after %d, the first %+v after %d", b, m, a, n)
	}
}

func TestTheSearchStops(t *testing.T) {
	draft := parsed(t, "int f(int a) { return a; }")
	never := lines("{\nno such thing\nat all\n}")
	n := 0
	r, err := Search(Options{Seed: 1, Tries: 50, Batch: 10, Furthest: 100}, []*csrc.File{draft}, fakeCompile(never, "", &n))
	if err != nil || r.Found || r.Source == "" {
		t.Errorf("result %+v, %v", r, err)
	}
	n = 0
	if r, _ = Search(Options{Seed: 1, Tries: 50, Batch: 10, Furthest: 1}, []*csrc.File{draft}, fakeCompile(never, "", &n)); n != 1 || r.Best < 1 {
		t.Errorf("a draft too far away was searched from: %d compiled, %+v", n, r)
	}
	broken := errors.New("no compiler")
	if _, err = Search(Options{Seed: 1, Tries: 50, Batch: 10}, []*csrc.File{draft},
		func([]string) ([]Compiled, error) { return nil, broken }); !errors.Is(err, broken) {
		t.Errorf("error %v", err)
	}
	none := func([]string) ([]Compiled, error) { return nil, nil }
	if r, err = Search(Options{Seed: 1, Tries: 50, Batch: 10}, []*csrc.File{draft}, none); err != nil || r.Source != "" {
		t.Errorf("no draft compiled, yet %+v, %v", r, err)
	}
}

func TestAStoppedSearchKeepsTheNearestSpelling(t *testing.T) {
	draft := parsed(t, "int f(int a) { return a; }")
	runs := 0
	stop := func(texts []string) ([]Compiled, error) {
		if runs++; runs > 2 {
			return nil, ErrStop
		}
		n := 0
		return fakeCompile(lines("{\nreturn a + 1;\n}"), "", &n)(texts)
	}
	r, err := Search(Options{Seed: 1, Tries: 1000, Batch: 10, Furthest: 100}, []*csrc.File{draft}, stop)
	if err != nil || r.Found || r.Source == "" || runs != 3 {
		t.Errorf("%d runs, result %+v, %v", runs, r, err)
	}
	if s, err := Shorten(Options{Seed: 1, Tries: 1000, Batch: 10}, parsed(t, "int f(int a) { int v0; v0 = a; return v0; }"), stop); err != nil || !strings.Contains(s, "v0") {
		t.Errorf("shortened to %s, %v", s, err)
	}
}

func TestShortenKeepsOnlyWhatIsStillEqual(t *testing.T) {
	src := parsed(t, "int f(int a) { int v0; int v1; v0 = a; v1 = v0; return v1; }")
	n := 0
	ok := func(texts []string) ([]Compiled, error) {
		n++
		var out []Compiled
		for i, s := range texts {
			out = append(out, Compiled{Index: i, Equal: func() bool { return strings.Contains(s, "return") && strings.Contains(s, "a;") }})
		}
		return out, nil
	}
	got, err := Shorten(Options{Seed: 1, Tries: 400, Batch: 10}, src, ok)
	if want := parsed(t, "int f(int a) { return a; }").String(); err != nil || got != want {
		t.Errorf("shortened to\n%s (%v)", got, err)
	}
	no := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for i := range texts {
			out[i] = Compiled{Index: i, Equal: func() bool { return false }}
		}
		return out, nil
	}
	if got, _ = Shorten(Options{Seed: 1, Tries: 100, Batch: 10}, src, no); got != src.String() {
		t.Errorf("changed to something that is not equal:\n%s", got)
	}
}

// wrongAt is code with one wrong instruction, at that offset.
type wrongAt int

func (wrongAt) Same() bool               { return false }
func (wrongAt) Distance() float64        { return 4 }
func (w wrongAt) Wrong() map[int]float64 { return map[int]float64{int(w): 4} }

func TestChangesGoWhereTheCodeIsWrong(t *testing.T) {
	src := "int f(int a) {"
	for i := 0; i < 30; i++ {
		src += " a = a + 1;"
	}
	f := parsed(t, src+" a = a * 3; return a; }")
	// each statement is one instruction, at an offset of ten times its line
	at := 0
	for i, l := range strings.Split(f.String(), "\n") {
		if strings.Contains(l, "a * 3") {
			at = 10 * (i + 1)
		}
	}
	h := heat(f, Compiled{Code: wrongAt(at), Line: func(at int) int { return at / 10 }})
	best := 0
	for i := range h {
		if h[i] > h[best] {
			best = i
		}
	}
	if best != 30 {
		t.Fatalf("the most wrong statement is %d, want 30: %v", best, h)
	}
	r, near := rand.New(rand.NewSource(1)), 0
	for i := 0; i < 400; i++ {
		x := &change{f: f, r: r}
		x.aim(h)
		if p, ok := x.pick(x.places(), func(p place) bool { return p.stmt().Kind == csrc.Simple }); ok && p.at >= 29 {
			near++
		}
	}
	if near < 250 || near == 400 {
		t.Errorf("%d of 400 changes went to the wrong statement or next to it, want most and not all", near)
	}
}
