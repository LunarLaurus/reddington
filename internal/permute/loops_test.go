package permute

import "testing"

func TestLoopsAreTurnedBack(t *testing.T) {
	for name, c := range map[string][2]string{
		"a walk": {
			"S1 *v0; S1 *v1; v0 = p; for (;;) { v1 = v0->f0; if (v1 == q) { break; } v0 = v1; } v0->f4 = 1;",
			"S1 *v0; S1 *v1; v0 = p; while (v0->f0 != q) { v0 = v0->f0; } v0->f4 = 1;"},
		"a walk whose next is needed later": {
			"S1 *v0; S1 *v1; v0 = p; for (;;) { v1 = v0->f0; if (v1 == q) { break; } v0 = v1; } v1->f4 = 1;",
			"S1 *v0; S1 *v1; v0 = p; for (;;) { v1 = v0->f0; if (v1 == q) { break; } v0 = v1; } v1->f4 = 1;"},
		"its first round, with a goto": {
			"S1 *v0; S1 *v1; v0 = p->f0; if (v0 == q) { v0 = p; goto L; } for (;;) { v1 = v0->f0; if (v1 == q) { break; } v0 = v1; } L: v0->f4 = 1;",
			"S1 *v0; S1 *v1; v0 = p; while (v0->f0 != q) { v0 = v0->f0; } L: v0->f4 = 1;"},
		"its first round, with an else and other forms of the test": {
			"S1 *v0; S1 *v1; v0 = p->f0; if (!v0) { v0 = p; } else { for (;;) { v1 = v0->f0; if (v1 == 0) { break; } v0 = v1; } } v0->f4 = 1;",
			"S1 *v0; S1 *v1; v0 = p; while (v0->f0 != 0) { v0 = v0->f0; } v0->f4 = 1;"},
		"a first round of something else": {
			"S1 *v0; v0 = p->f0; if (v0 == 0) { v0 = p; } else { while (v0->f0 != q) { v0 = v0->f0; } } v0->f4 = 1;",
			"S1 *v0; v0 = p->f0; if (v0 == 0) { v0 = p; } else { while (v0->f0 != q) { v0 = v0->f0; } } v0->f4 = 1;"},
		"what every round starts with": {
			"S1 *v0; if (p) { v0 = p; for (;;) { p = p->f0; v0->f4 = 1; if (!p) { break; } v0 = p; } }",
			"S1 *v0; while (p) { v0 = p; p = p->f0; v0->f4 = 1; }"},
		"a loop entered with a goto": {
			"S1 *v0; if (p != 0) { v0 = p; goto L; } return; L: p = p->f0; v0->f4 = 1; if (p != 0) { v0 = p; goto L; }",
			"S1 *v0; while (p != 0) { v0 = p; p = p->f0; v0->f4 = 1; }"},
		"memory taken from a block": {
			"S1 *v0; v0 = g_00420000; g_00420000 = (S1 *)((int)v0 + 8); if ((unsigned int)(int)g_00420000 > (unsigned int)g_00410000) { fn_00402000(8); } v0->f4 = 1;",
			"S1 *v0; v0 = g_00420000; g_00420000 = (S1 *)((int)g_00420000 + 8); if ((unsigned int)((int)v0 + 8) > (unsigned int)g_00410000) { fn_00402000(8); } v0->f4 = 1;"},
		"a count": {
			"int v0; v0 = 0; for (;;) { if (p->f4 == v0) { return; } v0 = v0 + 1; if (v0 >= 6) { break; } p = p->f0; }",
			"int v0; for (v0 = 0; v0 < 6; v0 = v0 + 1, p = p->f0) { if (p->f4 == v0) { return; } }"},
		"a count down behind its test": {
			"int v0; v0 = p->f4; if (q) { if (v0 <= 0) { goto L; } for (;;) { fn_00402000(q->f4); v0 = v0 - 1; if (v0 == 0) { break; } q = q->f0; } } L: ;",
			"int v0; v0 = p->f4; if (q) { for (; v0 > 0; v0 = v0 - 1, q = q->f0) { fn_00402000(q->f4); } }"},
		"a count up whose test names the start": {
			"int v0; if (p->f4 > 0) { v0 = 0; for (;;) { fn_00402000(v0); v0 += 1; if (v0 >= p->f4) { break; } } }",
			"int v0; for (v0 = 0; v0 < p->f4; v0 = v0 + 1) { fn_00402000(v0); }"},
		"a loop whose test leaves with a goto": {
			"if (!p) { goto L; } for (;;) { fn_00402000(p->f4); p = p->f0; if (!p) { break; } } L: q->f4 = 1;",
			"while (p) { fn_00402000(p->f4); p = p->f0; } q->f4 = 1;"},
		"a test that leads somewhere else": {
			"if (!p) { goto L; } for (;;) { fn_00402000(p->f4); p = p->f0; if (!p) { break; } } q->f4 = 1; L: q->f4 = 2;",
			"if (!p) { goto L; } do { fn_00402000(p->f4); p = p->f0; } while (p); q->f4 = 1; L: q->f4 = 2;"},
		"another test in front": {
			"int v0; v0 = p->f4; if (v0 > 1) { for (;;) { fn_00402000(q->f4); v0 = v0 - 1; if (v0 == 0) { break; } } }",
			"int v0; v0 = p->f4; if (v0 > 1) { do { fn_00402000(q->f4); v0 = v0 - 1; } while (v0 != 0); }"},
		"a condition that is a value, with two gotos": {
			"L: if (p) { if (p->f4 == 3) { goto X; } fn_00402000(p->f4); p = p->f0; goto L; } X: q->f4 = 1;",
			"while (p && p->f4 != 3 ? 1 : 0) { fn_00402000(p->f4); p = p->f0; } q->f4 = 1;"},
		"the same with one inside the other and a variable": {
			"int v0; L: if (p) { v0 = p->f4; if (v0 < 3) { fn_00402000(v0); p = p->f0; goto L; } } q->f4 = 1;",
			"int v0; while (p && p->f4 < 3 ? 1 : 0) { v0 = p->f4; fn_00402000(v0); p = p->f0; } q->f4 = 1;"},
		"the same one behind the other": {
			"L: if (!p) { goto X; } if (p->f4 == 3) { goto X; } p = p->f0; goto L; X: q->f4 = 1;",
			"while (p && p->f4 != 3 ? 1 : 0) { p = p->f0; } q->f4 = 1;"},
		"a list that frees itself, inside a loop": {
			"S1 *v0; S1 *v1; int v2; for (v2 = 0; v2 < 3; v2 = v2 + 1) { v0 = q->f0; if (!v0) { goto X; } L: v1 = v0->f0; fn_00402000(v0->f4); if (v1 != 0) { v0 = v1; goto L; } X: ; }",
			"S1 *v0; S1 *v1; int v2; for (v2 = 0; v2 < 3; v2 = v2 + 1) { v0 = q->f0; while (v0 != 0) { v1 = v0->f0; fn_00402000(v0->f4); v0 = v1; } }"},
		"one whose last is read later": {
			"S1 *v0; S1 *v1; v0 = q; for (;;) { v1 = v0->f0; fn_00402000(v0->f4); if (v1 == 0) { break; } v0 = v1; } v0->f4 = 1;",
			"S1 *v0; S1 *v1; v0 = q; for (;;) { v1 = v0->f0; fn_00402000(v0->f4); if (v1 == 0) { break; } v0 = v1; } v0->f4 = 1;"},
		"one store with two values": {
			"if (p) { p->f4 = 0; q->f0 = p; q->f4 = 3; return; } q->f4 = 3; q->f0 = 0;",
			"if (p) { p->f4 = 0; } else { p = 0; } q->f0 = p; q->f4 = 3;"},
		"one store with two values, one of them a call's": {
			"if (p) { q->f4 = fn_00402000(3); q->f0 = p; return; } q->f0 = p; q->f4 = 0;",
			"int v0; if (p) { v0 = fn_00402000(3); } else { v0 = 0; } q->f4 = v0; q->f0 = p;"},
		"one store with two values, the constant first": {
			"if (!p) { q->f4 = 3; q->f0 = 0; return; } p->f4 = 0; q->f0 = p; q->f4 = 3;",
			"if (p) { p->f4 = 0; } else { p = 0; } q->f0 = p; q->f4 = 3;"},
		"two stores that end differently": {
			"if (p) { q->f0 = p; q->f4 = 3; return; } q->f4 = 4; q->f0 = 0;",
			"if (p) { q->f0 = p; q->f4 = 3; return; } q->f4 = 4; q->f0 = 0;"},
		"two ways round": {
			"L: if (p) { if (p->f4 == 3) { goto X; } p = p->f0; if (!q) { goto L; } fn_00402000(q->f4); goto L; } X: q->f4 = 1;",
			"while (p && p->f4 != 3 ? 1 : 0) { p = p->f0; if (q) { fn_00402000(q->f4); } } q->f4 = 1;"},
		"a loop that was turned over": {
			"if (p) { for (;;) { if (p->f4 == 3) { break; } p = p->f0; if (!p) { break; } } } q->f4 = 1;",
			"while (p) { if (p->f4 == 3) { break; } p = p->f0; } q->f4 = 1;"},
		"a count from no constant": {
			"int v0; v0 = p->f4; for (;;) { if (q->f4 == v0) { return; } v0 = v0 + 1; if (v0 >= 6) { break; } q->f4 = 1; }",
			"int v0; v0 = p->f4; for (;;) { if (q->f4 == v0) { return; } v0 = v0 + 1; if (v0 >= 6) { break; } q->f4 = 1; }"},
	} {
		wrap := func(b string) string {
			return head + "extern S1 *g_00420000;\nvoid fn_00401000(S1 *p, S1 *q)\n{\n" + b + "\n}\n"
		}
		got, want := Loops(parsed(t, wrap(c[0]))), parsed(t, wrap(c[1]))
		tidy(want) // unused locals and labels go
		if got.String() != want.String() {
			t.Errorf("%s: made\n%s\nwant\n%s", name, got, want)
		}
	}
}

func TestAWalkCanKeepWhatItLoads(t *testing.T) {
	wrap := func(b string) string { return head + "void fn_00401000(S1 *p, S1 *q)\n{\n" + b + "\n}\n" }
	got := Keeping(parsed(t, wrap("while (p->f0 != q) { p->f4 = 1; p = p->f0; } p->f4 = 2;")))
	if want := parsed(t, wrap("S1 *v0; while ((v0 = p->f0) != q) { p->f4 = 1; p = v0; } p->f4 = 2;")); got == nil || got.String() != want.String() {
		t.Errorf("made\n%v", got)
	}
	if got := Keeping(parsed(t, wrap("while (p) { p = p->f0; }"))); got != nil {
		t.Errorf("there is nothing to keep in\n%s", got)
	}
}
