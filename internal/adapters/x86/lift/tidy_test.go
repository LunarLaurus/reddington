package lift

import "testing"

func TestTidyUsesArgumentsAndBlocks(t *testing.T) {
	in := "void f(int a0)\n{\n    int r_edi;\n    r_edi = a0;\n    if (!(*(int *)(r_edi + 24))) goto L23;\n    g(r_edi);\n    L23:;\n}\n"
	want := "void f(int a0)\n{\n    if (*(int *)(a0 + 24)) {\n        g(a0);\n    }\n}\n"
	if got := DialectFor("borland").tidy(in); got != want {
		t.Fatalf("tidy:\n%s\nwant:\n%s", got, want)
	}
}

func TestTidyLeavesAChangedRegisterAndASharedLabel(t *testing.T) {
	in := "    int r_esi;\n    r_esi = a0;\n    r_esi += 1;\n    if (r_esi) goto L9;\n    if (a0) goto L9;\n    g();\n    L9:;\n"
	if got := DialectFor("borland").tidy(in); got != in {
		t.Fatalf("tidy changed:\n%s", got)
	}
}
