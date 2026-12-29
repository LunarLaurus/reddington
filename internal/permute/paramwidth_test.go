package permute

import (
	"math/rand"
	"testing"
)

func TestAParameterOfADeclarationIsRetyped(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{"int f(int, int);", "int f(int, short);"},
		{"int f(int a, unsigned int b);", "int f(int a, short b);"},
		{"int g(int, int);", "int g(int, int);"},
		{"int f(int);", "int f(int);"},
		{"int f(void (*p)(int), int);", "int f(void (*p)(int), int);"},
	} {
		if got := retypeParam(c.in, "f", 1, "short"); got != c.want {
			t.Errorf("retypeParam(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestAGuardedStatementGoesIntoBothArms(t *testing.T) {
	from := parsed(t, "int fn_00401000(int a, int *p) { if (a) { a++; } else { a--; } if (a) { *p = a; } return a; }")
	want := parsed(t, "int fn_00401000(int a, int *p) { if (a) { a++; if (a) { *p = a; } } else { a--; if (a) { *p = a; } } return a; }").String()
	c := &change{f: from.Clone(), r: rand.New(rand.NewSource(1))}
	if !shareTail(c) {
		t.Fatal("nothing to move")
	}
	if got := c.f.String(); got != want {
		t.Errorf("made\n%s", got)
	}
}
