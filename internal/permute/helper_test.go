package permute

import (
	"math/rand"
	"strings"
	"testing"
)

func TestAHelpersBodyIsRewritten(t *testing.T) {
	for _, head := range []string{
		"inline int Pick(int a, int b) { if (a < b) return a; return b; }\n",
		"struct S1 { int f0; int Pick(int b) { if (f0 < b) return f0; return b; } };\n",
	} {
		from := parsed(t, head+"int fn_00401000(int a) { return a; }")
		if len(helpers(from)) != 1 {
			t.Fatalf("helpers of %q: %d", head, len(helpers(from)))
		}
		r, changed := rand.New(rand.NewSource(1)), false //nolint:gosec // G404: a repeatable choice
		for i := 0; i < 400 && !changed; i++ {
			g, name := mutateHelper(from, r)
			if name == "" {
				continue
			}
			text := g.String()
			changed = text != from.String() && strings.Contains(text, "fn_00401000")
			parsed(t, text)
		}
		if !changed {
			t.Errorf("no rewrite reached the helper of %q", head)
		}
	}
}
