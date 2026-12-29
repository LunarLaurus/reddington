package permute

import (
	"testing"

	"reddington/internal/csrc"
)

func gotoFile(t *testing.T, body string) *csrc.File {
	t.Helper()
	f, err := csrc.Parse("int f(int a, int b)\n{\n" + body + "\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestUnjumpRemovesEveryGoto(t *testing.T) {
	for name, body := range map[string]string{
		"skip":     "if (!a) goto L; g(); L: return b;",
		"back":     "L: g(); a--; if (a) goto L; return b;",
		"continue": "L: g(); if (a) { a--; goto L; } h(); if (b) { b--; goto L; } return 0;",
		"break":    "for (;;) { if (a) goto L; g(); a = h(); } L: return b;",
		"next":     "while (a) { if (b) goto N; g(); N: ; } return b;",
		"default":  "switch (a) { case 1: break; case 2: a = g(); goto L; case 3: a = h(); goto L; } a = k(); L: m(a); return 0;",
		"way out":  "if (a) goto fail; g(); if (b) goto fail; h(); return 1; fail: k(); return 0;",
	} {
		f := gotoFile(t, body)
		got := Unjump(f)
		if Jumps(got) != 0 {
			t.Errorf("%s: gotos left:\n%s", name, got)
		}
		if !SameFlow(f, got) {
			t.Errorf("%s: the flow changed:\n%s", name, got)
		}
	}
}

func TestSameFlow(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want bool
	}{
		{"if (!a) goto L; g(); L: return b;", "if (a) { g(); } return b;", true},
		{"if (a && b) g(); return 0;", "if (a != 0) { if (b) g(); } return 0;", true},
		{"L: g(); if (a) goto L; return 0;", "do { g(); } while (a); return 0;", true},
		{"L: g(); if (a) goto L; return 0;", "while (a) { g(); } return 0;", false},
		{"do { if (a) continue; g(); } while (b); return 0;", "for (;;) { if (a) continue; g(); if (!b) break; } return 0;", false},
		{"if (a) g(); h(); return 0;", "if (a) { g(); } else { h(); } return 0;", false},
		{"switch (a) { case 1: g(); case 2: h(); break; } return 0;", "switch (a) { case 1: g(); break; case 2: h(); break; } return 0;", false},
	} {
		if got := SameFlow(gotoFile(t, c.a), gotoFile(t, c.b)); got != c.want {
			t.Errorf("SameFlow(%q, %q) = %v", c.a, c.b, got)
		}
	}
}
