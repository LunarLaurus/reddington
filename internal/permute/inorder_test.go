package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

func TestInOrderKeepsTheCodeABranchJumpsOverAsTheBody(t *testing.T) {
	source := "int f(int a)\n{\n    int v;\n\n    if (a != 0) {\n        goto L1;\n    }\n    v = 0;\n    goto L2;\nL1:\n    v = g(a);\nL2:\n    return v;\n}\n"
	f, err := csrc.Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Join(strings.Fields(InOrder(f).String()), " ")
	if !strings.Contains(got, "v = 0; } else { v = g(a); }") {
		t.Errorf("%s", got)
	}
}
