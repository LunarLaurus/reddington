package csrc

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnUnbalancedParenthesisBeforeABraceIsAnErrorNotAPanic(t *testing.T) {
	for name, src := range map[string]string{
		"a parenthesis left open": "int g(int a;\n}\nint f(int a)\n{\n}\n",
		"a lone closing brace":    "}\nint f(int a)\n{\n}\n",
		"a block with no head":    "{\n}\nint f(int a)\n{\n}\n",
	} {
		f, err := Parse(src)
		if err == nil || f != nil {
			t.Errorf("%s: Parse = %v, %v; want an error", name, f, err)
		}
	}
}

const sample = `// 0x00401000 OPEN flags=/O2 size=57
#include <string.h>
struct S1;
struct S2 { S2 *f0; unsigned char f4_0 : 1; int unk8[3]; virtual void v0(int); int fn_00402000(int); };
struct S1 { int unk0; S2 *f4; char f8; };
extern S1 *g_00410000;
extern unsigned char g_00410004[];
extern "C" __declspec(dllimport) int __stdcall CloseHandle(int);
int fn_00403000(S1 *, int);

int S1::fn_00401000(int a, S2 *b)
{
    int v0;
    S2 *v1 = b;

    for (v0 = 0; v1; v1 = v1->f0, v0++) {
        if (v1->f4_0 && !(a & 4)) {
            break;
        } else if (g_00410004[v0 & 0xff] == '\n') {
            continue;
        }
    }
    do {
        v0 -= -3;
    } while (v0 < (a ? 1 : 2));
    switch (v0) {
    case 1:
        goto out;
    default:
        ((int (*)(int, int))v0)(v0 << 2, *(int *)((char *)b + 4));
    }
out:
    return (unsigned int)-v0 >> 3;
}
`

func TestASourceIsWrittenAsItWasRead(t *testing.T) {
	f, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.String(); got != sample {
		t.Errorf("written as\n%s", got)
	}
	if c := f.Clone(); c.String() != sample {
		t.Error("a clone differs")
	}
	if len(f.Func.Params) != 2 || f.Func.Params[1].Type != "S2 *" || f.Func.Name != "S1::fn_00401000" {
		t.Errorf("function %+v", f.Func)
	}
}

func TestACloneSharesNothing(t *testing.T) {
	f, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	c := f.Clone()
	c.Func.Body[0].Type = "char"
	c.Func.Body[2].E.Text = "zzz"
	c.Items[2].Members[0].Type = "int"
	c.Func.Params[0].Type = "char"
	if f.String() != sample {
		t.Error("changing the clone changed the original")
	}
}

func TestParenthesesFollowThePrecedence(t *testing.T) {
	for in, want := range map[string]string{
		"a - (b - c)":       "a - (b - c)",
		"(a - b) - c":       "a - b - c",
		"(a & 1) == 0":      "(a & 1) == 0",
		"a & 1 == 0":        "a & (1 == 0)",
		"(a, b)":            "a, b",
		"f((a, b))":         "f((a, b))",
		"-(-a)":             "-(-a)",
		"a - -3":            "a - -3",
		"*(a + 1)":          "*(a + 1)",
		"(*a)->f":           "(*a)->f",
		"(char)(a + b)":     "(char)(a + b)",
		"a = b = c":         "a = b = c",
		"(a ? b : c) ? d:e": "(a ? b : c) ? d : e",
		"!(a && b) || c":    "!(a && b) || c",
	} {
		f, err := Parse("void f(void) { " + in + "; }")
		if err != nil {
			t.Errorf("%s: %v", in, err)
			continue
		}
		if got := f.Func.Body[0].E.String(); got != want {
			t.Errorf("%s written as %s, want %s", in, got, want)
		}
	}
}

func TestAnImportedClassIsReadAsAType(t *testing.T) {
	src := "class __declspec(dllimport) CThing { public: int Add(int); };\nint f(CThing *c)\n{\n\treturn c->Add(1);\n}\n"
	f, err := Parse(src)
	if err != nil {
		t.Fatalf("an imported class: %v", err)
	}
	if got := f.String(); !strings.Contains(got, "__declspec(dllimport) CThing") || !strings.Contains(got, "CThing *c") {
		t.Errorf("written as:\n%s", got)
	}
}

func TestWhatIsNotUnderstoodIsRefused(t *testing.T) {
	for name, src := range map[string]string{
		"two functions":    "int f(void) { return 1; }\nint g(void) { return 2; }\n",
		"no function":      "extern int a;\n",
		"assembly":         "int f(void) { __asm { nop } }\n",
		"initialiser list": "int f(void) { int a[2] = {1, 2}; return a[0]; }\n",
		"preprocessor":     "int f(void) {\n#if 1\nreturn 1;\n#endif\n}\n",
		"no end":           "int f(void) { return 1;\n",
		"a stray sign":     "int f(void) { return 1 @ 2; }\n",
		"throw":            "void f(void) { x = throw 1; }\n",
		"new without end":  "void f(void) { x = new T(1; }\n",
	} {
		if _, err := Parse(src); err == nil || !strings.Contains(err.Error(), "line ") {
			t.Errorf("%s: error %v, want one that names the line", name, err)
		}
	}
}

// A method of a class from a header: a static local, an object built with arguments, new, delete and a number in exponent
// form are read and written back as they stand.
func TestAMethodThatUsesItsHeaders(t *testing.T) {
	const src = "struct Pair : public Base\n{\n    Pair(int a) { first = a; }\n};\ninline int twice(int n) { return n + n; }\nvoid K::draw(Port* port, char c)\n{\n    static char text[] = \" \";\n    Box r(*bounds());\n" +
		"    delete old;\n    old = new Frames(7);\n    if (c < 1e-100)\n        r.set(port, text);\n}\n"
	f, err := ParseWith(src, []string{"Port", "Box"})
	if err != nil {
		t.Fatal(err)
	}
	got := f.String()
	for _, want := range []string{"static char text[] = \" \";", "Box r(*bounds());", "delete old;", "new Frames(7)", "1e-100",
		"inline int twice(int n) { return n + n; }",
		"Pair(int a) { first = a; }"} {
		if !strings.Contains(got, want) {
			t.Errorf("%q is missing from:\n%s", want, got)
		}
	}
	again, err := ParseWith(got, []string{"Port", "Box"})
	if err != nil || again.String() != got {
		t.Errorf("reading what was written: %v", err)
	}
}

// A file remembers the header types it was read with, and so does a copy of it: a rewrite is read again with them.
func TestACopyKeepsTheHeaderTypes(t *testing.T) {
	f, err := ParseWith("int g(Port *port) { return 1; }\n", []string{"Port"})
	if err != nil {
		t.Fatal(err)
	}
	if got := f.Clone().Known; len(got) != 1 || got[0] != "Port" {
		t.Errorf("the copy knows %v, want [Port]", got)
	}
	if _, err := Parse("int g(Port *port) { return 1; }\n"); err == nil {
		t.Error("a type that no header gave was read")
	}
}

// TestSourcesOfAProject reads every source below CSRC_SOURCES, when it is set, and checks that writing it is stable.
func TestSourcesOfAProject(t *testing.T) {
	root := os.Getenv("CSRC_SOURCES")
	if root == "" {
		t.Skip("CSRC_SOURCES is not set")
	}
	n, refused := 0, 0
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".cpp" {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		n++
		f, err := Parse(string(raw))
		if err != nil {
			refused++
			t.Logf("%s: %v", path, err)
			return nil
		}
		once := f.String()
		if g, err := Parse(once); err != nil || g.String() != once {
			t.Errorf("%s: not stable: %v", path, err)
		}
		if out := os.Getenv("CSRC_OUT"); out != "" {
			rel, _ := filepath.Rel(root, path)
			_ = os.MkdirAll(filepath.Dir(filepath.Join(out, rel)), 0o750)
			_ = os.WriteFile(filepath.Join(out, rel), []byte(once), 0o600)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("%d sources, %d refused", n, refused)
}

func TestLinesSaysWhereAStatementStands(t *testing.T) {
	f, err := Parse(sample)
	if err != nil {
		t.Fatal(err)
	}
	text := strings.Split(f.String(), "\n")
	n := 0
	for s, l := range f.Lines() {
		n++
		first := map[StmtKind]string{If: "if (", For: "for (", DoWhile: "do {", Switch: "switch (", Goto: "goto ", Label: s.Label + ":", Return: "return", Break: "break;", Continue: "continue;"}[s.Kind]
		if first != "" && !strings.Contains(text[l-1], first) {
			t.Errorf("a statement that begins %q is said to stand on line %d: %s", first, l, text[l-1])
		}
	}
	if n < 14 {
		t.Errorf("%d statements", n)
	}
}

func TestPackedSeesAMemberOutOfPlace(t *testing.T) {
	for src, want := range map[string]bool{
		"struct S1 { short f0; int f2; };":                           true,
		"struct S1 { short f0; short unk2; int f4; };":               false,
		"struct S1 { char f0; char unk1[3]; int f4; int m(void); };": false,
		"struct S1 { char f0; short f1; };":                          true,
	} {
		f, err := Parse(src + "\nint f(void) { return 1; }")
		if err != nil {
			t.Fatal(err)
		}
		if f.Packed() != want {
			t.Errorf("%s: packed %v", src, !want)
		}
	}
}

func TestConvertTakesTheDeclarationWithAsManyParameters(t *testing.T) {
	f, err := Parse("struct S1 { int f0; };\nint f(int, S1 *);\nint f(int, int, S1 *);\nint g(int, ...);\n\nS1 *h(S1 *a, int b)\n{\n    b = f(1, b, b);\n    b = f(1, b);\n    b = g(a, a);\n    b = h(a, 1);\n    return b;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	f.Convert()
	for _, want := range []string{"b = f(1, b, (S1 *)b);", "b = f(1, (S1 *)b);", "b = g((int)a, a);", "b = (int)h(a, 1);", "return (S1 *)b;"} {
		if !strings.Contains(f.String(), want) {
			t.Errorf("no %q in\n%s", want, f)
		}
	}
}

func TestATypedefOfAFunctionPointerIsAType(t *testing.T) {
	src := "typedef int (__cdecl *call)(...);\n\nint fn_00401000(int a)\n{\n    return (*(call *)(a + 8))(a);\n}\n"
	f, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if got := f.String(); !strings.Contains(got, "(*(call *)(a + 8))(a)") {
		t.Errorf("%s", got)
	}
}

func TestANewExpressionIsReadAndWritten(t *testing.T) {
	source := "void f(int a)\n{\n    g = (int)new T(a, 1);\n}\n"
	file, err := Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	if got := file.String(); !strings.Contains(got, "g = (int)new T(a, 1);") {
		t.Errorf("%s", got)
	}
}
