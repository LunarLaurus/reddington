package csrc

import (
	"strings"
	"testing"
)

func TestPointerToMemberOperatorsAreReadAndWrittenBack(t *testing.T) {
	src := "struct S { int a; };\nstruct T { int data; int pfn; };\nint f(S *s, T v)\n{\n    return (s->*v.pfn)(1) + (v.*v.data);\n}\n"
	f, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	out := f.String()
	for _, want := range []string{"(s->*v.pfn)(1)", "v.*v.data"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if _, err := Parse(out); err != nil {
		t.Fatal(err)
	}
}
