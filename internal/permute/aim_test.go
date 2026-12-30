package permute

import (
	"math/rand"
	"testing"

	"reddington/internal/csrc"
)

func TestAChangeIsDrawnUntilItReachesAWrongStatement(t *testing.T) {
	f, err := csrc.Parse("int f(int a, int b)\n{\n    int x;\n    int y;\n    x = a + 1;\n    y = b + 2;\n    if (x > y)\n    {\n        return x - y;\n    }\n    return y + x;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	heat := make([]float64, len((&change{f: f}).places()))
	heat[len(heat)-1] = 1 // the last return
	want := wrongStatements(f, heat)
	count := func(mutator func(r *rand.Rand) *csrc.File) int {
		r, n := rand.New(rand.NewSource(1)), 0 //nolint:gosec // G404: a test that has to repeat
		for i := 0; i < 400; i++ {
			if g := mutator(r); g != nil && touches(g, want) {
				n++
			}
		}
		return n
	}
	blind := count(func(r *rand.Rand) *csrc.File { g, _ := mutate(f, nil, r, false); return g })
	aimed := count(func(r *rand.Rand) *csrc.File { g, _ := mutate(f, heat, r, false); return g })
	t.Logf("changes reaching the wrong statement: %d blind, %d aimed, of 400", blind, aimed)
	if aimed <= blind {
		t.Errorf("aiming did not help: %d against %d", aimed, blind)
	}
}
