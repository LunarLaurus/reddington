package permute

import (
	"strings"
	"testing"
)

func TestTwoChangesInDifferentPlacesAreMerged(t *testing.T) {
	text := func(s string) string { return strings.ReplaceAll(s, " ", "\n") }
	for _, c := range []struct{ base, a, b, want string }{
		{"a b c d e", "a B c d e", "a b c D e", "a B c D e"},
		{"a b c d e", "a c d e", "a b c d x y e", "a c d x y e"},
		{"a b c d e", "a b c d e", "z b c d e", "z b c d e"},
		{"a b c d e", "a X c d e", "a X c d Y", "a X c d Y"}, // one change is the same in both
		{"a b c d e", "a B c d e", "a Q c d e", ""},
		{"a b c", "a n b c", "a m b c", ""}, // two insertions in one place
	} {
		got, ok := merge(text(c.base), text(c.a), text(c.b))
		if ok != (c.want != "") || ok && got != text(c.want) {
			t.Errorf("%q + %q on %q = %q, %v", c.a, c.b, c.base, got, ok)
		}
	}
}

func TestImprovementsOfOneBatchAddUp(t *testing.T) {
	src := func(a, b, c string) string {
		return "int f(int x)\n{\n    " + a + "\n    g();\n    " + b + "\n    g();\n    " + c + "\n}\n"
	}
	base := src("x = 1;", "x = 2;", "x = 3;")
	made := func(s string) entry {
		return entry{text: parsed(t, s).String(), from: parsed(t, base).String(), was: 9}
	}
	got := together(made(src("x = 7;", "x = 2;", "x = 3;")), []entry{made(src("x = 1;", "x = 8;", "x = 3;")), made(src("x = 6;", "x = 2;", "x = 3;")),
		made(src("x = 1;", "x = 2;", "x = 9;"))})
	if len(got) != 2 || got[1].text != parsed(t, src("x = 7;", "x = 8;", "x = 9;")).String() {
		t.Errorf("%d: %v", len(got), got)
	}
}
