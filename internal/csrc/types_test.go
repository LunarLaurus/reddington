package csrc

import (
	"strings"
	"testing"
)

func TestConvertAddsTheCastsAPointerNeeds(t *testing.T) {
	f, err := Parse(`struct S2;
struct S1 { S2 *f0; int f4; S1 *fn_00402000(int); };
struct S2 { int f0; };
extern S1 *g_00410000;
int __stdcall fn_00403000(S1 *, int);

S2 *f(S1 *a, int b, char c)
{
    S2 *v;

    v = b;
    v = a->f0;
    v = 0;
    b = a;
    b = a + 4;
    b = (char *)a + 4;
    fn_00403000(b, v);
    b = a->fn_00402000(v)->f4;
    if (a == b || a == v || a != 0) {
        return c;
    }
    return a;
}
`)
	if err != nil {
		t.Fatal(err)
	}
	f.Convert()
	got := f.String()
	for _, want := range []string{"v = (S2 *)b;", "v = a->f0;", "v = 0;", "b = (int)a;", "b = (int)a + 4;", "b = (int)((char *)a + 4);",
		"fn_00403000((S1 *)b, (int)v);", "b = a->fn_00402000((int)v)->f4;", "(int)a == b", "a == (S1 *)v", "a != 0", "return (S2 *)(int)c;", "return (S2 *)a;",
		"int __stdcall fn_00403000(S1 *, int);"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	f.Convert()
	if again := f.String(); again != got {
		t.Errorf("a second time changes it again:\n%s", again)
	}
}

func TestTypeOfFollowsTheDeclarations(t *testing.T) {
	f, err := Parse("struct S1 { S1 *f0; unsigned char f4; char *fn_1(int); };\nextern short g[];\nint *h(void);\n\n" +
		"void S1::m(int a) { S1 v; S1 *p; p->f0; v.f4; g[1]; *h(); &v; this; p->f0->fn_1(1); (char)a; a ? p : 0; q; p + 1; a = p; }")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, s := range f.Func.Body {
		if s.Kind == Simple {
			got = append(got, f.TypeOf(s.E))
		}
	}
	if want := "S1 *|unsigned char|short|int|S1 *|S1 *|char *|char|S1 *|int|S1 *|int"; strings.Join(got, "|") != want {
		t.Errorf("types %s\nwant  %s", strings.Join(got, "|"), want)
	}
}

func TestAnElementOfAnArrayOfPointersIsAPointer(t *testing.T) {
	src := "struct S1 { int f0; S1 *f4[4]; };\nextern S1 *g_00410000[];\n\nint fn_00401000(S1 *p, int a)\n{\n    p->f4[a] = p;\n    g_00410000[a] = p->f4[1];\n    return g_00410000[a]->f0;\n}\n"
	f, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	f.Convert()
	if got := f.String(); strings.Contains(got, "(int)") || strings.Contains(got, "(S1 *)") {
		t.Errorf("needless casts:\n%s", got)
	}
}

func TestAClassFromAHeaderIsATypeInACast(t *testing.T) {
	if _, err := Parse("#include <w.h>\nvoid fn_00401000(int a)\n{\n  ((CThing *)(*(CThing **)(a + 4)))->Go();\n}\n"); err != nil {
		t.Fatal(err)
	}
}
