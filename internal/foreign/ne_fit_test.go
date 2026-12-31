package foreign

import (
	"strings"
	"testing"
)

func TestALearnedDeclarationThatDoesNotFitTheBodyIsNotUsed(t *testing.T) {
	cases := []struct {
		line, body, name string
		want             bool
	}{
		{"extern void __far Set(int n);", "  Set(0);\n", "Set", true},
		{"extern void __far Set(int n);", "  v = (int *)Set(0);\n", "Set", false},
		{"extern void __far Set(int n);", "  if (x) Set(0);\n  else Set(1);\n", "Set", true},
		{"extern int __far P(const char __far *f, ...);", "  P();\n", "P", false},
		{"extern int __far P(const char __far *f, ...);", "  P(s,1);\n", "P", true},
		{"extern unsigned __far L[];", "  L = v;\n", "L", false},
		{"extern unsigned __far L[];", "  v = -1 - L;\n", "L", false},
		{"extern unsigned __far L[];", "  v = L[2] + 1;\n  f(L);\n", "L", true},
	}
	for _, c := range cases {
		if got := fits(c.line, c.body, c.name); got != c.want {
			t.Errorf("%s in %q: %v", c.line, c.body, got)
		}
	}
}

func TestSeveralNamesInOneDeclarationAreLearnedApart(t *testing.T) {
	k := Learn16(map[string]string{"a.c": "extern HANDLE one, two;\n"})
	if k.Lines["one"] != "extern HANDLE one;" || k.Lines["two"] != "extern HANDLE two;" {
		t.Errorf("%q", k.Lines)
	}
}

func TestAHeadOnTwoLinesIsReplacedWhole(t *testing.T) {
	k := Known16{Lines: map[string]string{"F": "extern int __far F(int a, int b);"}}
	got, ok := k.declare("unsigned __far\nF(int p, int q)\n\n{\n  return p;\n}\n", "F")
	if !ok || !strings.HasPrefix(got, "int __far F(int p, int q)\n") {
		t.Errorf("%v %q", ok, got)
	}
}
