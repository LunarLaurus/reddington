package permute

import (
	"strings"
	"testing"
)

// applied returns the file after one edit.
func applied(lines []string, e edit) string { return strings.Join(applyEdit(lines, e), "\n") }

func TestSwapParamsRewritesTheDefinitionThePrototypeAndEveryCall(t *testing.T) {
	src := strings.Split(`static int add(int a, int b);
int use(int x, int y) {
  return add(x, y) + add(1, y);
}
static int add(int a, int b)
{
  return a - b;
}`, "\n")
	edits := swapParams(src)
	if len(edits) != 1 {
		t.Fatalf("%d edits, want 1", len(edits))
	}
	want := `static int add(int b, int a);
int use(int x, int y) {
  return add(y, x) + add(y, 1);
}
static int add(int b, int a)
{
  return a - b;
}`
	if got := applied(src, edits[0]); got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

func TestSwapParamsGivesOneEditPerAdjacentPair(t *testing.T) {
	src := strings.Split("static void f(int a, int b, int c) {\n}\nvoid g(void) { f(1, 2, 3); }", "\n")
	edits := swapParams(src)
	if len(edits) != 2 {
		t.Fatalf("%d edits, want 2", len(edits))
	}
	if got := applied(src, edits[1]); !strings.Contains(got, "f(int a, int c, int b)") || !strings.Contains(got, "f(1, 3, 2);") {
		t.Errorf("second edit:\n%s", got)
	}
}

func TestSwapParamsRefusesWhatCouldChangeMeaning(t *testing.T) {
	for name, src := range map[string]string{
		"not static, so callers elsewhere": "int add(int a, int b) { return a - b; }\nint u(void) { return add(1, 2); }",
		"its address taken":                "static int add(int a, int b) { return a - b; }\nint (*fp)(int, int) = add;",
		"an argument with a side effect":   "static int add(int a, int b) { return a - b; }\nint u(int i) { return add(i++, i); }",
		"an argument that calls":           "static int add(int a, int b) { return a - b; }\nint u(int i) { return add(g(i), i); }",
		"an assignment in an argument":     "static int add(int a, int b) { return a - b; }\nint u(int i) { return add(i = 2, i); }",
		"a call over two lines":            "static int add(int a, int b) { return a - b; }\nint u(int i) { return add(i,\n i); }",
		"a string argument":                "static int add(char *a, int b) { return b; }\nint u(int i) { return add(\"a,b\", i); }",
		"a wrong number of arguments":      "static int add(int a, int b) { return a - b; }\nint u(int i) { return add(i); }",
		"one parameter":                    "static int neg(int a) { return -a; }\nint u(int i) { return neg(i); }",
		"a call on its own header line":    "static int sub(int a, int b) { return b ? sub(a, b - 1) : a; }\nint u(void) { return sub(1, 2); }",
		"a forbidden construct":            "static int add(int a, int b) { __asm nop; return a; }\nint u(void) { return add(1, 2); }",
	} {
		if edits := swapParams(strings.Split(src, "\n")); len(edits) != 0 {
			t.Errorf("%s: %d edits, want none", name, len(edits))
		}
	}
}
