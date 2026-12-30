package csrc

import (
	"strings"
	"testing"
)

const sixteen = `#include <string.h>
extern int __far *g;
static __inline int twice(int x) { return x + x; }
void __far __pascal F(char __near *p, int n)
{
	int __far *q;

	q = (int __far *)g;
	*q = twice(n);
}
`

func TestOnlyAStaticInlineFunctionIsAHelper(t *testing.T) {
	body := "void F(int n)\n{\n\tn = twice(n);\n}\n"
	for name, helper := range map[string]string{
		"static inline":  "static __inline int twice(int x) { return x + x; }\n",
		"inline only":    "__inline int twice(int x) { return x + x; }\n",
		"static only":    "static int twice(int x) { return x + x; }\n",
		"a plain helper": "int twice(int x) { return x + x; }\n",
	} {
		f, err := Parse(helper + body)
		helperKept := err == nil && f.Func != nil && f.Func.Name == "F"
		if want := name == "static inline"; helperKept != want {
			t.Errorf("%s: the function is F: %v (error %v), want %v", name, helperKept, err, want)
		}
	}
}

func TestADistanceWordIsPartOfATypeAndANameLikeOneIsNot(t *testing.T) {
	for src, want := range map[string]string{
		"void F(char __huge *p)\n{\n\t*p = 0;\n}\n":           "char __huge *p",
		"void F(char * __far p)\n{\n\t*p = 0;\n}\n":           "char *__far p",
		"void F(int n)\n{\n\tint __near *q;\n\n\tq = 0;\n}\n": "int __near *q;",
		// In 32-bit code _far and _near are names like any other.
		"int _far;\nint _near;\nvoid F(int n)\n{\n\t_far = _near + n;\n}\n": "_far = _near + n;",
	} {
		f, err := Parse(src)
		if err != nil || f.Func == nil || f.Func.Name != "F" || !strings.Contains(f.String(), want) {
			t.Errorf("want %q: %v\n%s", want, err, f)
		}
	}
}

func TestASixteenBitSourceReadsAndWritesBack(t *testing.T) {
	f, err := Parse(sixteen)
	if err != nil {
		t.Fatal(err)
	}
	text := f.String()
	for _, want := range []string{"__far __pascal F", "char __near *", "static __inline int twice(int x)", "(int __far *)"} {
		if !strings.Contains(text, want) {
			t.Errorf("%q is missing from\n%s", want, text)
		}
	}
	again, err := Parse(text)
	if err != nil || again.String() != text {
		t.Errorf("reading it again: %v\n%s", err, text)
	}
}

func TestAVariableNamedLikeATypeIsAValueWhateverFollowsIt(t *testing.T) {
	// Each body uses `thing` (also a struct tag) as a value, first as a statement, then after a "(".
	var bodies []string
	for _, stmt := range []string{"thing = 0;", "thing[0] = 1;", "thing.flags = 1;"} {
		bodies = append(bodies, "\t"+stmt+"\n\treturn 0;\n")
	}
	for _, expr := range []string{"thing == 1", "thing != 1", "thing < 1", "thing <= 1", "thing > 1", "thing >= 1", "thing + 1",
		"thing / 1", "thing % 1", "thing ? 1 : 2", "thing && 1", "thing || 1", "thing | 1", "thing ^ 1", "thing->flags",
		"thing.flags", "thing[0]"} {
		bodies = append(bodies, "\treturn ("+expr+");\n")
	}
	for _, body := range bodies {
		src := "struct thing {\n\tint flags;\n};\nint F(void)\n{\n" + body + "}\n"
		f, err := Parse(src)
		if err != nil || f.Func == nil || !strings.Contains(f.String(), "thing") {
			t.Errorf("%v\n%s", err, body)
		}
	}
	// A real cast of the same name still reads as one.
	f, err := Parse("struct thing {\n\tint flags;\n};\nint F(int n)\n{\n\treturn ((struct thing *)n)->flags;\n}\n")
	if err != nil || !strings.Contains(f.String(), "(struct thing *)") {
		t.Errorf("a cast: %v\n%v", err, f)
	}
}

func TestAVariableNamedLikeAStructTagIsNotACast(t *testing.T) {
	src := "struct thing {\n\tint flags;\n};\nint __far F(struct thing __far *thing)\n{\n\tthing->flags = 1;\n\treturn (thing->flags & 4) ? 1 : 2;\n}\n"
	f, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if text := f.String(); !strings.Contains(text, "thing->flags & 4") || !strings.Contains(text, "thing->flags = 1;") {
		t.Errorf("written back as\n%s", text)
	}
}

func TestSixteenBitSpellingsTheSearchMustRead(t *testing.T) {
	for name, src := range map[string]string{
		"a cast to a far function": "void __far F(void)\n{\n\tg = (void (__far *)())h(1);\n\t(*(void (__far *)())g)();\n}\n",
		"a cast to a far struct":   "void __far F(void)\n{\n\tg = (struct entry __far *)(h + 1);\n}\n",
		"a register local":         "int __far F(void)\n{\n\tregister int n = g;\n\treturn n;\n}\n",
		"sizeof without brackets":  "void __far F(char __far *p)\n{\n\tcopy(p, sizeof *p);\n}\n",
	} {
		f, err := Parse(src)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		text := f.String()
		again, err := Parse(text)
		if err != nil || again.String() != text {
			t.Errorf("%s, reading it again: %v\n%s", name, err, text)
		}
		for _, want := range []string{"(void (__far *)())", "(struct entry __far *)", "register int n", "sizeof(*p)"} {
			if strings.Contains(src, strings.Replace(want, "sizeof(*p)", "sizeof *p", 1)) && !strings.Contains(text, want) {
				t.Errorf("%s: %q is missing from\n%s", name, want, text)
			}
		}
	}
}
