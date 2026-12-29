package lift

import "testing"

// A test of a variable against zero through a cast to its own type says nothing a plain test does not.
func TestPlainTestsDropTheCastToTheVariablesOwnType(t *testing.T) {
	in := "extern char g_a;\nextern int g_b;\nif ((char)g_a != (char)0) goto L1;\nif (!((char)g_a != (char)0)) {\n" +
		"if ((char)g_a == (char)0) goto L1;\nif ((char)g_b != (char)0) goto L1;"
	want := "extern char g_a;\nextern int g_b;\nif (g_a) goto L1;\nif (!g_a) {\n" +
		"if (!g_a) goto L1;\nif ((char)g_b != (char)0) goto L1;"
	if got := plainTests(in); got != want {
		t.Errorf("plainTests =\n%s\nwant\n%s", got, want)
	}
}

func TestNegateDoesNotStackNots(t *testing.T) {
	if got := negate("!g_a"); got != "g_a" {
		t.Errorf("negate = %q", got)
	}
	if got := negate("!g_a && b"); got != "!(!g_a && b)" {
		t.Errorf("negate = %q", got)
	}
}
