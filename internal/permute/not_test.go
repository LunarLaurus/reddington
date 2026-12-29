package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

// Exchanging the arms of "a || b" has to give "!a && !b": "!(a || b)" compiles to other jumps. A Borland range test was
// one rewrite from matching and could not get there.
func TestFlippingArmsOfAJointConditionNegatesBothSides(t *testing.T) {
	draft, err := csrc.Parse("int f(int a)\n{\n    if (a < 22 || a > 25) {\n        g();\n    } else {\n        h();\n    }\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range allChanges(entry{text: draft.String(), file: draft}, map[string]bool{}, false) {
		f := e.file
		if strings.Contains(f.String(), "if ((a >= 22) && (a <= 25)) {\n        h();") {
			return
		}
	}
	t.Error("the arms were not exchanged with the condition negated side by side")
}
