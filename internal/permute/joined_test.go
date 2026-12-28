package permute

import (
	"strings"
	"testing"
)

// oneLine is a source on one line, for comparison.
func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

func TestATailThatTwoWaysEndWithIsJoined(t *testing.T) {
	f := parsed(t, "int f(int a) { int v0; if (a) { v0 = 1; L: g_00410000 = v0; return v0; } v0 = 2; goto L; }")
	got := oneLine(InOrderJoined(f).String())
	want := "if (!a) { v0 = 2; } else { v0 = 1; } g_00410000 = v0; return v0; }" // L has no jump left, so no label
	if !strings.Contains(got, want) {
		t.Errorf("got\n%s\nwant it to hold\n%s", got, want)
	}
}

func TestPlainInOrderLeavesTheJumpAlone(t *testing.T) {
	f := parsed(t, "int f(int a) { int v0; if (a) { v0 = 1; L: g_00410000 = v0; return v0; } v0 = 2; goto L; }")
	if got := InOrder(f).String(); !strings.Contains(got, "goto") {
		t.Errorf("InOrder joined it:\n%s", got)
	}
}

// What the joined form must not touch.
func TestATailIsNotJoinedWhenTheShapeIsAnotherOne(t *testing.T) {
	for name, src := range map[string]string{
		"the if has an else": "int f(int a) { int v0; if (a) { v0 = 1; L: g_00410000 = v0; return v0; } " +
			"else { v0 = 3; } v0 = 2; goto L; }",
		"the tail does not end the arm": "int f(int a) { int v0; if (a) { v0 = 1; L: g_00410000 = v0; v0 = 5; } " +
			"v0 = 2; goto L; }",
		"the jump leads to another label": "int f(int a) { int v0; if (a) { v0 = 1; L: g_00410000 = v0; return v0; } " +
			"v0 = 2; goto M; M: return 0; }",
	} {
		got := InOrderJoined(parsed(t, src)).String()
		want := InOrder(parsed(t, src)).String()
		if got != want {
			t.Errorf("%s: joined\n%s\nwhere InOrder gave\n%s", name, got, want)
		}
	}
}

// A label between the if and the jump is another way in: the jump is not the end of the way the if was not taken.
func TestATailIsNotJoinedAcrossALabel(t *testing.T) {
	src := "int f(int a, int z) { int v0; if (z) { goto M; } if (a) { v0 = 1; L: g_00410000 = v0; return v0; } " +
		"v0 = 2; M: v0 = 4; goto L; }"
	if got := structure(parsed(t, src), sharedTail).String(); got != parsed(t, src).String() {
		t.Errorf("joined across a label:\n%s", got)
	}
}

// Only a jump to the label of the tail joins it.
func TestATailIsNotJoinedByAJumpToAnotherLabel(t *testing.T) {
	src := "int f(int a, int z) { int v0; if (z) { goto M; } if (a) { v0 = 1; L: g_00410000 = v0; return v0; } " +
		"v0 = 2; goto M; M: v0 = 4; return v0; }"
	if got := structure(parsed(t, src), sharedTail).String(); strings.Contains(got, "if (!a)") {
		t.Errorf("joined by a jump to another label:\n%s", got)
	}
}

// With nothing before the label the arm is empty: the joined form is an if over the other way alone.
func TestATailWithNoArmBeforeItsLabelHasNoElse(t *testing.T) {
	f := parsed(t, "int f(int a) { int v0; if (a) { L: g_00410000 = 1; return 1; } v0 = 2; goto L; }")
	got := oneLine(InOrderJoined(f).String())
	if strings.Contains(got, "else") || !strings.Contains(got, "if (!a) { v0 = 2; } g_00410000 = 1; return 1;") {
		t.Errorf("got\n%s", got)
	}
}
