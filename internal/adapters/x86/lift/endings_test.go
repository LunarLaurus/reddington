package lift

import (
	"strings"
	"testing"
)

func TestEndingsTryEachReturnThenAll(t *testing.T) {
	text := "int f(int a)\n{\n    if (a) {\n        return 1;\n    }\n    return 0;\n}\n"
	got := DialectFor("borland-4.02").Endings(text)
	if len(got) != 3 || !strings.Contains(got[0], "return 1; goto dead0; dead0:;") ||
		!strings.Contains(got[1], "return 0; goto dead1; dead1:;") || strings.Count(got[2], "goto dead") != 2 {
		t.Fatalf("endings:\n%s", strings.Join(got, "---\n"))
	}
	if got := DialectFor("msc-6.0-386").Endings(text); got != nil {
		t.Fatalf("msc has no such habit: %v", got)
	}
}
