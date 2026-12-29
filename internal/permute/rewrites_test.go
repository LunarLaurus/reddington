package permute

import (
	"math/rand"
	"os"
	"strings"
	"testing"

	"reddington/internal/csrc"
)

func parsed(t *testing.T, src string) *csrc.File {
	t.Helper()
	f, err := csrc.Parse(src)
	if err != nil {
		t.Fatalf("%v in\n%s", err, src)
	}
	return f
}

const head = "struct S1 { S1 *f0; int f4; unsigned char f8; };\nextern int g_00410000;\nextern int g_00410004;\nint fn_00402000(int);\nint fn_00403000(int, int, int);\n\n"

// TestEachRewriteDoesWhatItsNameSays gives every rewrite a body and a body it has to be able to make of it.
func TestEachRewriteDoesWhatItsNameSays(t *testing.T) {
	cases := map[string][2]string{
		"merge-copy":        {"int v0; int v1; v0 = a; v1 = v0; return v1;", "int v0; v0 = a; return v0;"},
		"merge-copies":      {"int v0; int v1; v0 = a; v1 = v0; return v1;", "return a;"},
		"inline-value":      {"int v0; v0 = p->f4; return v0;", "return p->f4;"},
		"read-after-step":   {"int v0; for (;;) { if (a == v0) { return 1; } v0 = p->f4; if (v0 == 0) { break; } p = (S1 *)((int)p + 4); } return 0;", "int v0; for (;;) { if (a == v0) { return 1; } p = (S1 *)((int)p + 4); v0 = (int)p->f0; if (v0 == 0) { break; } } return 0;"},
		"own-pointer":       {"do { p->f4 |= *(int *)(a - (int)p + (int)p); p = (S1 *)((int)p + 4); } while (g_00410000); return 0;", "int *v0; v0 = (int *)a; do { p->f4 |= *v0; p = (S1 *)((int)p + 4); v0 += 1; } while (g_00410000); return 0;"},
		"in-field":          {"short v0; for (v0 = 0; v0 < a; v0++) { p->f4 = v0; } return 0;", "Short v0; for (v0.i = 0; v0.i < a; v0.i++) { p->f4 = v0.i; } return 0;"},
		"split-mask":        {"if (!(p->f8 & 0x30)) { return 1; } return 0;", "if (!((p->f8 & 0x10) || (p->f8 & 0x20))) { return 1; } return 0;"},
		"take-memory":       {"int v0; v0 = g_00410000; g_00410000 = v0 + 8; if (g_00410000 > a) { return 1; } return v0;", "int v0; v0 = g_00410000; g_00410000 = g_00410000 + 8; if (v0 + 8 > a) { return 1; } return v0;"},
		"reread-value":      {"S1 *v0; v0 = p->f0; while (v0 != 0) { p = v0; v0 = p->f0; } return p->f4;", "while (p->f0 != 0) { p = p->f0; } return p->f4;"},
		"split-variable":    {"int v0; v0 = a; fn_00402000(v0); v0 = 2; return v0;", "int v1; int v0; v1 = a; fn_00402000(v1); v0 = 2; return v0;"},
		"name-value":        {"return p->f4;", "int v0; v0 = p->f4; return v0;"},
		"swap-stmts":        {"p->f4 = 1; g_00410000 = 2; return 0;", "g_00410000 = 2; p->f4 = 1; return 0;"},
		"reorder-decls":     {"int v0; char v1; v0 = 1; v1 = 2; return v0 + v1;", "char v1; int v0; v0 = 1; v1 = 2; return v0 + v1;"},
		"copy-tail":         {"if (a) { goto L; } fn_00402000(1); L: return 5;", "if (a) { return 5; } fn_00402000(1); return 5;"},
		"goto-to-if":        {"if (a) { goto L; } fn_00402000(1); L: return 5;", "if (!a) { fn_00402000(1); } return 5;"},
		"arms-to-ternary":   {"if (a) { fn_00402000(a); return 5; } fn_00402000(0); return 5;", "fn_00402000(a ? a : 0); return 5;"},
		"join-conditions":   {"if (a) { return 1; } if (p) { return 1; } return 0;", "if (a || p) { return 1; } return 0;"},
		"split-condition":   {"if (a && p) { return 1; } return 0;", "if (a) { if (p) { return 1; } } return 0;"},
		"flip-if":           {"if (a) { return 1; } return 0;", "if (!a) { return 0; } return 1;"},
		"flip-conditional":  {"return a ? p->f4 : 0;", "return a == 0 ? 0 : p->f4;"},
		"arm-return":        {"if (a) { g(); } else { h(); return; }", "if (a) { g(); return; } else { h(); return; }"},
		"tail-out":          {"if (a) { return 1; } else { g(); return 2; }", "if (a) { return 1; } else { g(); } return 2;"},
		"unwrap-else":       {"if (a) { return 1; } else { g_00410000 = 2; } return 0;", "if (a) { return 1; } g_00410000 = 2; return 0;"},
		"share-tail":        {"if (a) { p->f4 = 1; g_00410000 = 2; } else { g_00410000 = 2; } return 0;", "if (a) { p->f4 = 1; } else { } g_00410000 = 2; return 0;"},
		"mirror-cmp":        {"return a < 5;", "return a <= 4;"},
		"sink-case-tail":    {"switch (a) { case 1: p->f4 = 1; break; default: p->f4 = 2; break; } g_00410000 = a; return 0;", "switch (a) { case 1: p->f4 = 1; g_00410000 = a; break; default: p->f4 = 2; g_00410000 = a; break; } return 0;"},
		"lift-case-tail":    {"switch (a) { case 1: p->f4 = 1; g_00410000 = a; break; default: p->f4 = 2; g_00410000 = a; break; } return 0;", "switch (a) { case 1: p->f4 = 1; break; default: p->f4 = 2; break; } g_00410000 = a; return 0;"},
		"case-exit":         {"switch (a) { case 1: p->f4 = 1; break; } return 0;", "switch (a) { case 1: p->f4 = 1; return 0; } return 0;"},
		"declared-type":     {"return fn_00402000(a);", "return fn_00402000(a); // retype"},
		"move-global":       {"return 0;", "return 0; // moved"},
		"struct-tail":       {"Tail v0; v0.f0 = a; return v0.f0;", "Tail v0; v0.f0 = a; return v0.f0; // cut"},
		"guard-loop":        {"while (p->f4) { p->f8 = 1; } return 0;", "while (1) { if (!p->f4) { break; } p->f8 = 1; } return 0;"},
		"change-type":       {"int v0; v0 = a; return v0;", "unsigned char v0; v0 = a; return v0;"},
		"param-width":       {"return a;", "return a;"},
		"explicit-cast":     {"return (char)a;", "return a;"},
		"return-directly":   {"int v0; if (a) { v0 = 1; goto L; } v0 = 2; L: return v0;", "int v0; if (a) { return 1; } v0 = 2; return v0;"},
		"return-shared":     {"if (a) { return 1; } return 2;", "int v0; if (a) { v0 = 1; goto out; } v0 = 2; out: return v0;"},
		"return-truth":      {"return fn_00402000(a);", "return fn_00402000(a) != 0;"},
		"change-loop":       {"while (p) { p = p->f0; } return 0;", "if (p) { do { p = p->f0; } while (p); } return 0;"},
		"count-down":        {"for (a = 0; a < 8; a++) { p->f4 = 1; } return 0;", "a = 8; if (a > 0) { do { p->f4 = 1; } while (--a); } return 0;"},
		"join-store":        {"if (p) { p->f4 = 1; g_00420000 = p; } else { g_00420000 = 0; } return 0;", "if (p) { p->f4 = 1; } else { p = 0; } g_00420000 = p; return 0;"},
		"value-condition":   {"while (p && p->f4) { p = p->f0; } return 0;", "while ((p && p->f4) ? 1 : 0) { p = p->f0; } return 0;"},
		"loop-step":         {"for (; p; p = p->f0) { p->f4 = 1; a++; } return 0;", "for (; p; a++, p = p->f0) { p->f4 = 1; } return 0;"},
		"swap-commutative":  {"return a + g_00410000;", "return g_00410000 + a;"},
		"compound":          {"a = a * 3; return a;", "a *= 3; return a;"},
		"hoist-temp":        {"int v0 = a; return v0;", "int v0; v0 = a; return v0;"},
		"index-to-pointer":  {"return ((int *)p)[a];", "return *((int *)p + a);"},
		"regroup":           {"return a - (g_00410000 - 3);", "return a - g_00410000 + 3;"},
		"shift-form":        {"return a << 3;", "return a * 8;"},
		"inc-form":          {"p->f4 += 1; return 0;", "p->f4++; return 0;"},
		"test-stored":       {"int v0; v0 = g_00410000; g_00410000 -= 1; if (v0 - 1 < 0) { return 1; } return 0;", "g_00410000 -= 1; if (g_00410000 < 0) { return 1; } return 0;"},
		"conditional-value": {"if (a) { return 1; } return 0;", "return a != 0;"},
		"copy-structure":    {"S1 v0; v0.f0 = p->f0; v0.f4 = p->f4; return fn_00402000((int)&v0);", "S1 v0; v0 = *p; return fn_00402000((int)&v0);"},
		"use-constant":      {"int v0; v0 = a; if (v0) { return 1; } return v0;", "int v0; v0 = a; if (v0) { return 1; } return 0;"},
		"bit-fields":        {"p->f8 |= 8; if (p->f8 & 0x30) { p->f8 &= -9; } return 0;", "p->f8_3 = 1; if (p->f8_4) { p->f8_3 = 0; } return 0;"},
		"flag-word":         {"p->f8_3 = 1; if (p->f8_4) { p->f8_3 = 0; } return 0;", "p->f8 |= 0x8; if (p->f8 & 0x30) { p->f8 &= ~0x8; } return 0;"},
		"gather-locals":     {"int v0; int v1; v0 = a; v1 = v0 + 1; return v1;", "Locals0 v2; v2.v0 = a; v2.v1 = v2.v0 + 1; return v2.v1;"},
		"scope-block":       {"int v0; v0 = a; fn_00402000(v0); return 0;", "{ int v0; v0 = a; fn_00402000(v0); } return 0;"},
		"pair-local":        {"int v0; v0 = a; return v0;", "Locals0 v1; v1.v0 = a; return v1.v0;"},
		"drop-statement":    {"p->f4 = 1; return 0;", "return 0;"},
		"step-inside":       {"int v0; v0 = g_00410000; g_00410000 += 1; if (v0 > 0) { return 1; } return 0;", "if (g_00410000++ > 0) { return 1; } return 0;"},
		"assign-inside":     {"int v0; v0 = fn_00402000(a); if (v0 == 0) { return 1; } return v0;", "int v0; if ((v0 = fn_00402000(a)) == 0) { return 1; } return v0;"},
		"fold-tail":         {"if (a) { p->f4 = 1; g_00410000 = 2; return 0; } g_00410000 = 2; return 0;", "if (a) { p->f4 = 1; } g_00410000 = 2; return 0;"},
		"goto-to-else":      {"if (a) { fn_00402000(1); goto L; } fn_00402000(2); L: return 5;", "if (a) { fn_00402000(1); } else { fn_00402000(2); } return 5;"},
		"join-tail":         {"if (a) { p->f4 = 1; L: g_00410000 = 2; return 0; } p->f4 = 3; goto L;", "if (!a) { p->f4 = 3; } else { p->f4 = 1; } g_00410000 = 2; return 0;"},
		"jumps-to-blocks":   {"if (a) { goto L; } fn_00402000(1); L: return 5;", "if (!a) { fn_00402000(1); } return 5;"},
		"goto-to-break":     {"while (a) { if (p) { goto L; } fn_00402000(1); } L: return 5;", "while (a) { if (p) { break; } fn_00402000(1); } return 5;"},
		"if-to-goto":        {"if (!a) { fn_00402000(1); } return 5;", "if (a) { goto L; } fn_00402000(1); L: return 5;"},
		"cross-jump":        {"if (a) { p->f4 = 1; return 0; } p->f4 = 2; if (p) { p->f4 = 1; return 0; } return 3;", "if (a) { L: p->f4 = 1; return 0; } p->f4 = 2; if (p) { goto L; } return 3;"},
		"argument-type":     {"return fn_00402000(p->f8);", "return fn_00402000(p->f8); // char"},
		"wide-argument":     {"return fn_00403000(a, 5, 0);", "return fn_00403000(a, 5); // wide"},
		"own-parameter":     {"int v0; return fn_00402000((int)&v0);", "return fn_00402000((int)&a);"},
		"return-value":      {"if (a) { return; } p->f4 = 1; // void", "if (a) { return 0; } p->f4 = 1; return 0;"},
		"return-object":     {"p->f4 = 1; // void", "p->f4 = 1; return (int)p;"},
		"choose-value":      {"return ((a != 3) - 1 & -4) + 6;", "return a != 3 ? 6 : 2;"},
		"test-copy":         {"S1 *v0; while (p) { v0 = p; p = p->f0; fn_00402000((int)v0); } return 0;", "S1 *v0; while ((v0 = p) != 0) { p = p->f0; fn_00402000((int)v0); } return 0;"},
		"read-stored":       {"S1 *v0; v0 = p->f0; p->f0 = v0; v0->f4 = 1; return 0;", "S1 *v0; v0 = p->f0; p->f0 = v0; p->f0->f4 = 1; return 0;"},
		"step-parameter":    {"int v0; v0 = a + g_00410000; return v0;", "a += g_00410000; return a;"},
		"before-condition":  {"if (a) { p->f4 = g_00410000; } return 0;", "int v0; v0 = g_00410000; if (a) { p->f4 = v0; } return 0;"},
		"one-structure":     {"g_00410000 = 0; g_00410004 = a; return 0;", "G410000 *v0; v0 = (G410000 *)&g_00410000; v0->f0 = 0; v0->f4 = a; return 0; // struct"},
		"walk-list":         {"S1 *v0; S1 *v1; v0 = p->f0; if (v0 != 0) { do { v1 = v0; v0 = v0->f0; } while (v0 != 0); v1->f4 = a; return; } p->f4 = a; // void", "S1 *v1; v1 = p; while (v1->f0) { v1 = v1->f0; } v1->f4 = a; // void"},
		"step-walk":         {"if (!p->f4) { return 1; } for (;;) { if (!p->f8) { return 1; } p = (S1 *)((int)p + 4); } // words", "while (p->f4) { p = (S1 *)((int)p + 4); } return 1; // words"},
		"move-case":         {"switch (a) { case 1: return 5; case 2: case 4: p->f4 = 1; break; default: return 7; } return 0;", "switch (a) { case 2: case 4: p->f4 = 1; break; default: return 7; case 1: return 5; } return 0;"},
		"fill-loop":         {"if (a) { memset((void *)p, 0, a * 4); } return 0;", "int v1; int *v0; v0 = (int *)p; for (v1 = 0; v1 < a; v1++) { v0[v1] = 0; } return 0;"},
		"pass-pair":         {"return fn_00403000(a, p->f4, 0);", "return fn_00403000(*(Pair *)&a, 0); // pair"},
		"while-break":       {"for (;; p = p->f0) { if (p == 0) { break; } a++; } return a;", "while (p != 0) { a++; p = p->f0; } return a;"},
		"offset-to-index":   {"return *(short *)(a + 6);", "return ((short *)a)[3];"},
		"unused-local":      {"return 1;", "int unused = 0; return 1;"},
		"callee-convention": {"return fn_00402000(a);", "return fn_00402000(a); // stdcall"},
		"empty-branch":      {"if (a) { } else { p->f4 = 1; } return 0;", "if (!a) { p->f4 = 1; } return 0;"},
		"copy-parameter":    {"p->f4 = 1; return 0;", "S1 *v0 = p; v0->f4 = 1; return 0;"},
		"copy-before-loop":  {"while (p->f4) { p->f8 = 1; } return 0;", "S1 *v0 = p; while (v0->f4) { v0->f8 = 1; } return 0;"},
		"move-declaration":  {"int v0 = g_00410000; p->f4 = 1; return v0;", "p->f4 = 1; int v0 = g_00410000; return v0;"},
	}
	for _, w := range table {
		if w.tree == nil {
			continue
		}
		c, ok := cases[w.name]
		if !ok {
			t.Errorf("rewrite %s has no case here", w.name)
			continue
		}
		wrap := func(b string) string {
			h := head
			if strings.Contains(b, "Short ") {
				h = "struct Short { short i; };\n" + h
			}
			if strings.Contains(b, "f8_") {
				h = strings.Replace(h, "unsigned char f8;", "unsigned char f8_0 : 3; unsigned char f8_3 : 1; unsigned char f8_4 : 2; unsigned char f8_6 : 2;", 1)
			}
			if strings.Contains(b, "Tail ") {
				h = "struct Tail { int f0; int unk4; };\n" + h
			}
			ret := "int"
			for mark, with := range map[string][2]string{" // char": {"2000(int)", "2000(unsigned char)"}, " // pair": {"int fn_00403000(int, int, int);", "int fn_00403000(Pair, int);"}, " // wide": {"3000(int, int, int)", "3000(int, __int64)"}, " // stdcall": {"int fn_00402000(int);", "int __stdcall fn_00402000(int);"}, " // void": {}, " // retype": {"int fn_00402000(int);", "char fn_00402000(int);"}, " // moved": {"extern int g_00410000;\nextern int g_00410004;", "extern int g_00410004;\nextern int g_00410000;"}, " // cut": {"int f0; int unk4;", "int f0;"}, " // words": {"unsigned char f8", "int f8"},
				" // struct": {"g_00410004;\n", "g_00410004;\nstruct G410000 { int f0; int f4; };\n"}} {
				if strings.HasSuffix(b, mark) {
					b = strings.TrimSuffix(b, mark)
					if h = strings.Replace(h, with[0], with[1], 1); mark == " // void" {
						ret = "void"
					}
				}
			}
			if strings.Contains(b, "(Pair *)") {
				h = pairDecl + "\n" + h
			}
			return h + ret + " fn_00401000(int a, S1 *p) { " + b + " }"
		}
		from, want := parsed(t, wrap(c[0])), parsed(t, wrap(c[1])).String()
		if w.name == "param-width" {
			want = strings.Replace(want, "int a,", "short a,", 1)
		}
		if w.name == "gather-locals" {
			want = strings.Replace(want, "int fn_00403000(int, int, int);\n", "int fn_00403000(int, int, int);\nstruct Locals0 { int v0; int v1; };\n", 1)
		}
		if w.name == "pair-local" {
			want = strings.Replace(want, "int fn_00403000(int, int, int);\n", "int fn_00403000(int, int, int);\nstruct Locals0 { int v0; int v1; };\n", 1)
		}
		r, got := rand.New(rand.NewSource(1)), map[string]bool{}
		for i := 0; i < 400 && !got[want]; i++ {
			x := &change{f: from.Clone(), r: r}
			if w.tree(x) {
				tidy(x.f)
				got[x.f.String()] = true
			}
		}
		if !got[want] {
			t.Errorf("%s never made\n%s\nof\n%s", w.name, want, from)
			for g := range got {
				t.Logf("made\n%s", g)
			}
		}
		if w.long {
			continue
		}
		listed := map[string]bool{}
		for _, t := range changes(from, w, map[string]bool{}) {
			listed[t.text] = true
		}
		if !listed[want] {
			t.Errorf("%s: what chance finds is not among the %d changes in order", w.name, len(listed))
		}
	}
	if len(cases) != len(TreeRewrites()) {
		t.Errorf("%d cases for %d rewrites", len(cases), len(TreeRewrites()))
	}
}

// TestWhatARewriteMakesIsASource runs long chains of rewrites and reads each result again: a rewrite that breaks the
// tree would show as text that means something else.
func TestWhatARewriteMakesIsASource(t *testing.T) {
	f := parsed(t, head+`int fn_00401000(int a, S1 *p)
{
    int v0;
    S1 *v1;

    v0 = 0;
    if (!p) {
        goto L1;
    }
    v1 = p;
    do {
        if (v1->f8 == 3 && a) {
            v0 = v0 + 1;
        } else {
            fn_00402000(v1->f4);
        }
        v1 = v1->f0;
    } while (v1);
    for (; a > 0; a--) {
        g_00410000 += a * 4;
    }
L1:
    if (g_00410000) {
        return v0;
    }
    return a ? 1 : 0;
}
`)
	r := rand.New(rand.NewSource(7))
	start := f.String()
	for chain := 0; chain < 200; chain++ {
		g := f
		for i := 0; i < 25; i++ {
			n, name := Mutate(g, r)
			if n == nil {
				continue
			}
			text := n.String()
			again, err := csrc.Parse(text)
			if err != nil {
				t.Fatalf("after %s: %v\n%s", name, err, text)
			}
			if again.String() != text {
				t.Fatalf("after %s the source reads as another one:\n%s\n---\n%s", name, text, again)
			}
			if len(text) > 4000 {
				break
			}
			g = n
		}
	}
	if f.String() != start {
		t.Error("a rewrite changed the source it was given")
	}
}

func TestTidyDropsWhatNothingUses(t *testing.T) {
	f := parsed(t, "int f(int a) { int v0; int v1; v0 = 1; goto L1; v0 = 2; L1: return v0; L2: return 3; }")
	tidy(f)
	if got := f.String(); strings.Contains(got, "v1") || strings.Contains(got, "= 2") || strings.Contains(got, "L2") || strings.Contains(got, "return 3") {
		t.Errorf("left\n%s", got)
	}
}

func TestTheDocumentationNamesEveryRewrite(t *testing.T) {
	doc, err := os.ReadFile("../../docs/GENERATORS.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range append(TextRewrites(), TreeRewrites()...) {
		if !strings.Contains(string(doc), "`"+name+"`") {
			t.Errorf("docs/GENERATORS.md does not name the rewrite %s", name)
		}
	}
}

func TestAMemberThatIsUsedWholeStaysPlain(t *testing.T) {
	for _, body := range []string{"p->f8 |= 8; return p->f8;", "p->f8 |= 5; return 0;", "p->f8 |= 6; return p->f8 & 2;", "p->f8 = 1; return 0;"} {
		c := &change{f: parsed(t, head+"int fn_00401000(int a, S1 *p) { "+body+" }"), r: rand.New(rand.NewSource(1))}
		if bitFields(c) {
			t.Errorf("%s became\n%s", body, c.f)
		}
	}
}

func TestAReturnThatSeveralGotosShareStaysOne(t *testing.T) {
	wrap := func(b string) string { return head + "int fn_00401000(int a, S1 *p) { int v0; " + b + " }" }
	from := "if (a) { v0 = fn_00402000(1); goto L; } if (p) { v0 = 2; goto L; } v0 = 3; L: return v0;"
	want := "if (a) { v0 = fn_00402000(1); } else { if (p) { v0 = 2; } else { v0 = 3; } } return v0;"
	if got, want := OneWayOut(parsed(t, wrap(from))).String(), parsed(t, wrap(want)).String(); got != want {
		t.Errorf("became\n%s", got)
	}
}

func TestAValueThatIsEitherOfTwoConditions(t *testing.T) {
	wrap := func(b string) string { return head + "int fn_00401000(int a, S1 *p) { int v0; int v1; " + b + " }" }
	for _, from := range []string{
		"if (a > 5) { goto C; } T: v0 = 1; L: g_00410000 = v0; return v0; C: v0 = fn_00402000(4); if (v0) { goto T; } goto L;",
		"if (a > 5) { goto C; } T: v0 = 1; L: g_00410000 = v0; return v0; C: v0 = fn_00402000(4); if (v0 == 0) { goto L; } goto T;",
		"if (a > 5) { goto C; } T: v0 = 1; L: g_00410000 = v0; return v0; C: v1 = fn_00402000(4); if (v1) { goto T; } v0 = 0; goto L;",
		"if (a > 5) { goto C; } T: v0 = 1; L: g_00410000 = v0; return v0; C: v1 = fn_00402000(4); if (v1 != 0) { goto T; } v0 = v1; goto L;",
	} {
		want := parsed(t, head+"int fn_00401000(int a, S1 *p) { int v0; v0 = a <= 5 || fn_00402000(4); g_00410000 = v0; return v0; }").String()
		if got := Structure(parsed(t, wrap(from))).String(); got != want {
			t.Errorf("%q became\n%s", from, got)
		}
	}
}

func TestABlockThatWasMovedAwayComesHome(t *testing.T) {
	wrap := func(b string) string { return head + "int fn_00401000(int a, S1 *p) { " + b + " }" }
	for from, want := range map[string]string{
		"if (a) { goto L; } M: fn_00402000(1); return 2; L: p->f4 = 1; goto M;":                             "if (a) { p->f4 = 1; } fn_00402000(1); return 2;",
		"if (a) { goto L; } if (p) { goto K; } M: return a; K: a = 3; goto M; L: fn_00402000(1); return 7;": "if (a) { fn_00402000(1); return 7; } if (p) { a = 3; } return a;",
		"L: a = fn_00402000(a); if (a) { goto K; } return a; K: p = p->f0; goto L;":                         "for (;;) { a = fn_00402000(a); if (!a) { break; } p = p->f0; } return a;",
		"if (a) { goto L; } fn_00402000(1); goto L; L: return 2;":                                           "if (!a) { fn_00402000(1); } return 2;",
	} {
		got := map[string]bool{Structure(parsed(t, wrap(from))).String(): true, OneWayOut(parsed(t, wrap(from))).String(): true}
		if want := parsed(t, wrap(want)).String(); !got[want] {
			for g := range got {
				t.Errorf("%q became\n%s", from, g)
			}
		}
	}
}

func TestVariablesOfDifferentTypesAreMergedWithCasts(t *testing.T) {
	f := parsed(t, head+"int fn_00401000(int a, S1 *p) { int v0; S1 *v1; v0 = p->f4; v1 = (S1 *)v0; v0 = v1->f4; v1 = (S1 *)v0; return v1->f4; }")
	c := &change{f: f, r: rand.New(rand.NewSource(1))}
	if mergeCopies(c) {
		t.Fatal("the drafts begin with a pointer and an int in one variable")
	}
	for range 2 {
		if !mergeCopy(c) {
			t.Fatal("nothing was merged")
		}
	}
	if got := f.String(); !strings.Contains(got, "= (S1 *)p->f4;") && !strings.Contains(got, "((S1 *)v0)->f4") {
		t.Errorf("no cast in\n%s", got)
	}
}

func TestTheHabitsOfAProgrammer(t *testing.T) {
	for from, want := range map[string]string{
		"for (;;) { a += 2; if (a > 9) { break; } } return a;":                            "do { a += 2; } while (a <= 9); return a;",
		"for (;;) { if (a > 9) { break; } a += 2; } return a;":                            "while (a <= 9) { a += 2; } return a;",
		"if (p) { do { p = p->f0; } while (p); } return 0;":                               "while (p) { p = p->f0; } return 0;",
		"int v0; v0 = g_00410000; g_00410000 = v0 + 1; return fn_00402000(v0);":           "return fn_00402000(g_00410000++);",
		"int v0; int v1; v0 = p->f4; v1 = v0 - 1; p->f4 = v1; fn_00402000(v0); return 0;": "fn_00402000(p->f4--); return 0;",
		"int v0; v0 = a; a += 1; fn_00402000(v0); return v0;":                             "int v0; v0 = a++; fn_00402000(v0); return v0;",
		"int v0; v0 = a; a += 2; return v0;":                                              "int v0; v0 = a; a += 2; return v0;",
	} {
		wrap := func(b string) string { return head + "int fn_00401000(int a, S1 *p) { " + b + " }" }
		if got, want := Habits(parsed(t, wrap(from))).String(), parsed(t, wrap(want)).String(); got != want {
			t.Errorf("%q became\n%s", from, got)
		}
	}
}

func TestTheOtherWaysToSayAStep(t *testing.T) {
	for _, c := range []struct {
		apply      func(*change) bool
		from, want string
	}{
		{stepInside, "int v0; v0 = a; a--; fn_00402000(v0); return v0;", "int v0; v0 = a--; fn_00402000(v0); return v0;"},
		{stepInside, "a = a + 1; return fn_00402000(a);", "return fn_00402000(++a);"},
		{assignInside, "int v0; if ((v0 = fn_00402000(a)) == 0) { return 1; } return v0;", "int v0; v0 = fn_00402000(a); if (v0 == 0) { return 1; } return v0;"},
	} {
		wrap := func(b string) string { return head + "int fn_00401000(int a, S1 *p) { " + b + " }" }
		from, want := parsed(t, wrap(c.from)), parsed(t, wrap(c.want)).String()
		r, found := rand.New(rand.NewSource(1)), false
		for i := 0; i < 100 && !found; i++ {
			x := &change{f: from.Clone(), r: r}
			found = c.apply(x) && x.f.String() == want
		}
		if !found {
			t.Errorf("%q never became %q", c.from, c.want)
		}
	}
	// A loop's condition is worked out each time round, so nothing may move into it.
	x := &change{f: parsed(t, head+"int fn_00401000(int a, S1 *p) { a += 1; while (a) { p = p->f0; } return 0; }"), r: rand.New(rand.NewSource(1))}
	if stepInside(x) {
		t.Errorf("a step moved into a loop: %s", x.f.String())
	}
}

// A value that a condition reads is often read again under it: one variable holds it for both.
func TestNameValueReachesIntoTheArmsOfTheStatement(t *testing.T) {
	wrap := func(b string) string { return head + "int fn_00401000(int a, S1 *p) { " + b + " }" }
	from := parsed(t, wrap("if (p->f4 > a) { g_00410000 = p->f4; } else { g_00410004 = p->f4; } return 0;"))
	want := parsed(t, wrap("int v0; v0 = p->f4; if (v0 > a) { g_00410000 = v0; } else { g_00410004 = v0; } return 0;")).String()
	var w rewrite
	for _, x := range table {
		if x.name == "name-value" {
			w = x
		}
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 400; i++ {
		x := &change{f: from.Clone(), r: r}
		if w.tree(x) {
			tidy(x.f)
			if x.f.String() == want {
				return
			}
		}
	}
	t.Errorf("name-value never made\n%s\nof\n%s", want, from)
}

// A value read from a far table is near once it has a variable, and a byte read into one is often held as an int.
func TestNameValueDeclaresAPlainLocalForAFarByte(t *testing.T) {
	const tables = "extern unsigned char __far g_00430000[];\nint fn_00401000(int a) { "
	from := parsed(t, tables+"if (g_00430000[a] > a) { return g_00430000[a]; } return 0; }")
	var w rewrite
	for _, x := range table {
		if x.name == "name-value" {
			w = x
		}
	}
	r, got := rand.New(rand.NewSource(1)), map[string]bool{}
	for i := 0; i < 600; i++ {
		x := &change{f: from.Clone(), r: r}
		if w.tree(x) {
			tidy(x.f)
			got[x.f.String()] = true
		}
	}
	for _, typ := range []string{"unsigned char", "int"} {
		want := parsed(t, tables+typ+" v0; v0 = g_00430000[a]; if (v0 > a) { return v0; } return 0; }").String()
		if !got[want] {
			t.Errorf("name-value never made\n%s", want)
		}
	}
	for s := range got {
		if strings.Contains(s, "__far v0") {
			t.Fatalf("a local was declared far:\n%s", s)
		}
	}
}

func TestTwoParametersBecomeOnePairPassedByValue(t *testing.T) {
	f := parsed(t, "extern void fn_00402000(int, int, int); void f(int a, int b, int c) { fn_00402000(a, b, c); }")
	seen := map[string]bool{}
	for seed := int64(0); seed < 40; seed++ {
		x := &change{f: f.Clone(), r: rand.New(rand.NewSource(seed))}
		if passPair(x) {
			seen[x.f.String()] = true
		}
	}
	for got := range seen {
		if strings.Contains(got, "fn_00402000(int, Pair)") && strings.Contains(got, "Pair b)") && strings.Contains(got, "fn_00402000(a, b);") {
			return
		}
	}
	t.Fatalf("never made: %v", seen)
}
