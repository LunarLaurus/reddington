package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// misplaced measures a source by how many of its lines are not where the target has them.
type misplaced struct{ have, want []string }

func (m misplaced) Distance() float64 {
	n := 0
	for i, l := range m.want {
		if i >= len(m.have) || m.have[i] != l {
			n++
		}
	}
	return float64(n)
}
func (m misplaced) Same() bool             { return m.Distance() == 0 }
func (m misplaced) Wrong() map[int]float64 { return nil }

func TestTheSearchTriesEveryDeclarationOrderFirst(t *testing.T) {
	draft := parsed(t, "void f(void) { int a; int b; int c; int d; int e; int g; int h; int i; i = a; }")
	want := parsed(t, "void f(void) { int i; int b; int h; int d; int e; int g; int c; int a; i = a; }").String()
	compile := func(texts []string) ([]Compiled, error) {
		out := make([]Compiled, len(texts))
		for n, s := range texts {
			out[n] = Compiled{Index: n, Code: misplaced{strings.Split(s, "\n"), strings.Split(want, "\n")},
				Equal: func() bool { return s == want }}
		}
		return out, nil
	}
	r, err := Search(Options{Seed: 1, Tries: 1, Batch: 1, Furthest: 100}, []*csrc.File{draft}, compile)
	if err != nil || !r.Found || r.Source != want {
		t.Fatalf("found %v (%v) after %d\n%s", r.Found, err, r.Tried, r.Source)
	}
}
