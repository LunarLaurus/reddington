package lift

import (
	"strings"
	"testing"
)

func TestAFunctionThatRunsOffItsEndIsTriedWithAReturnBeforeDeadCode(t *testing.T) {
	d := DialectFor("borland-4.02")
	got := d.Endings("unsigned short __stdcall fn_1(int a)\n{\n    g(a);\n}\n")
	if len(got) != 1 || !strings.HasPrefix(got[0], "void __stdcall fn_1(") || !strings.Contains(got[0], "return; goto deadEnd; deadEnd:;\n}") {
		t.Fatalf("%q", got)
	}
	for _, e := range d.Endings("int fn_1(int a)\n{\n    if (a) {\n        return 1;\n    }\n    g(a);\n}\n") {
		if strings.Contains(e, "deadEnd") {
			t.Errorf("a function that gives a value elsewhere: %q", e)
		}
	}
}
