package twins

import (
	"strings"
	"testing"
)

// inImage says an address lies in the fake image 0x400000..0x500000.
func inImage(va uint32) bool { return va >= 0x400000 && va < 0x500000 }

func TestMaskWildcardsARelativeCallAndRecordsItsTarget(t *testing.T) {
	// call 0x401100 from 0x401000: e8 fb 00 00 00; ret
	code := []byte{0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3}
	shape, refs, ok := Mask(code, 0x401000, inImage)
	if !ok {
		t.Fatal("did not decode")
	}
	if len(refs) != 1 || refs[0].Offset != 1 || refs[0].Len != 4 || refs[0].Target != 0x401100 {
		t.Fatalf("refs = %+v", refs)
	}
	if string(shape) != string([]byte{0xe8, 0, 0, 0, 0, 0xc3}) {
		t.Fatalf("shape = %x", shape)
	}
}

func TestMaskWildcardsAnAbsoluteAddressButNotASmallConstant(t *testing.T) {
	// mov eax,[0x0049a000]; add eax,0x10; ret
	code := []byte{0xa1, 0x00, 0xa0, 0x49, 0x00, 0x83, 0xc0, 0x10, 0xc3}
	shape, refs, ok := Mask(code, 0x401000, inImage)
	if !ok || len(refs) != 1 || refs[0].Target != 0x0049a000 || refs[0].Offset != 1 {
		t.Fatalf("refs = %+v ok=%v", refs, ok)
	}
	if shape[7] != 0x10 {
		t.Fatalf("the constant 0x10 was masked: %x", shape)
	}
}

func TestMaskWildcardsAnImmediateThatPointsIntoTheImage(t *testing.T) {
	// push 0x0049b010; call [0x004a0000]; add esp,4; ret
	code := []byte{0x68, 0x10, 0xb0, 0x49, 0x00, 0xff, 0x15, 0x00, 0x00, 0x4a, 0x00, 0x83, 0xc4, 0x04, 0xc3}
	_, refs, ok := Mask(code, 0x401000, inImage)
	if !ok || len(refs) != 2 || refs[0].Target != 0x0049b010 || refs[1].Target != 0x004a0000 {
		t.Fatalf("refs = %+v", refs)
	}
}

func TestTwoFunctionsThatDifferOnlyInTargetsShareAKey(t *testing.T) {
	a := []byte{0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3} // call 0x401100 from 0x401000
	b := []byte{0xe8, 0x0b, 0x01, 0x00, 0x00, 0xc3} // call 0x401220 from 0x401110
	ka, _, _ := Mask(a, 0x401000, inImage)
	kb, _, _ := Mask(b, 0x401110, inImage)
	if string(ka) != string(kb) {
		t.Fatalf("keys differ: %x %x", ka, kb)
	}
	c := []byte{0x8b, 0x41, 0x08, 0xc3}
	d := []byte{0x8b, 0x41, 0x0c, 0xc3}
	kc, _, _ := Mask(c, 0x401000, inImage)
	kd, _, _ := Mask(d, 0x401000, inImage)
	if string(kc) == string(kd) {
		t.Fatal("a field offset was masked: getters of different fields share a key")
	}
}

func TestRewriteRenamesTheFunctionAndItsTargets(t *testing.T) {
	src := "// 0x00401000 MATCH flags=/O2 size=6\nvoid fn_00401100();\n\nvoid fn_00401000()\n{\n    fn_00401100();\n}\n"
	got, err := Rewrite(src, 0x00401000, 0x00401110, 6, map[uint32]uint32{0x00401100: 0x00401220})
	if err != nil {
		t.Fatal(err)
	}
	want := "// 0x00401110 MATCH flags=/O2 size=6\nvoid fn_00401220();\n\nvoid fn_00401110()\n{\n    fn_00401220();\n}\n"
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestRewriteDoesNotHandOnTheDonorsGuessedName(t *testing.T) {
	src := "// 0x00401000 MATCH flags=-3 size=6\n// fn_00401000 (src: GUESS, low)\nint AddScore() { return 0; }\n"
	got, err := Rewrite(src, 0x00401000, 0x00401110, 6, nil)
	if err != nil || got != "// 0x00401110 MATCH flags=-3 size=6\nint fn_00401110() { return 0; }\n" {
		t.Fatalf("%v: %q", err, got)
	}
}

func TestRewriteRenamesGlobalsAndKeepsOtherNames(t *testing.T) {
	src := "// 0x00401000 MATCH flags=/O1 size=9\nextern int g_0049a000;\nint fn_00401000() { return g_0049a000 + 16; }\n"
	got, err := Rewrite(src, 0x00401000, 0x00402000, 9, map[uint32]uint32{0x0049a000: 0x0049a004})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "extern int g_0049a004;") || !strings.Contains(got, "fn_00402000()") ||
		!strings.Contains(got, "g_0049a004 + 16") {
		t.Fatalf("got\n%s", got)
	}
}

func TestRewriteRefusesANameItCannotMap(t *testing.T) {
	// The source names g_0049a000, but the pair map does not hold it: the twin's reference is unknown.
	src := "// 0x00401000 MATCH flags=/O1 size=9\nextern int g_0049a000;\nint fn_00401000() { return g_0049a000; }\n"
	if _, err := Rewrite(src, 0x00401000, 0x00402000, 9, map[uint32]uint32{}); err == nil {
		t.Fatal("an unmapped address name was kept")
	}
}

func TestRewriteRefusesAMemberFunctionDeclaredInAHeader(t *testing.T) {
	// The class is declared in a shared header that names fn_0045dfa0: renaming only the definition would not compile,
	// and a generator does not edit shared headers.
	src := "// 0x0045dfa0 MATCH flags=/O2 size=7\n#include \"class_l.h\"\nvoid ObjL::fn_0045dfa0() { field_00 = 0; }\n"
	if _, err := Rewrite(src, 0x0045dfa0, 0x00476d60, 7, nil); err == nil || !strings.Contains(err.Error(), "declared") {
		t.Fatalf("err = %v, want a refusal naming the declaration", err)
	}
	// Declared in the same file, the member function is renamed in both places.
	own := "// 0x0045dfa0 MATCH flags=/O2 size=7\nstruct ObjL { int f; void fn_0045dfa0(); };\nvoid ObjL::fn_0045dfa0() { f = 0; }\n"
	got, err := Rewrite(own, 0x0045dfa0, 0x00476d60, 7, nil)
	if err != nil || strings.Count(got, "fn_00476d60") != 2 {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestRewriteRefusesASourceWithTwoFunctionHeaders(t *testing.T) {
	src := "// 0x00401000 MATCH flags=/O1 size=4\nint fn_00401000() { return 0; }\n// 0x00401010 MATCH flags=/O1 size=4\n"
	if _, err := Rewrite(src, 0x00401000, 0x00402000, 4, nil); err == nil {
		t.Fatal("a file with two headers was rewritten")
	}
}

func TestPairsMapsTargetsInOrder(t *testing.T) {
	from := []Ref{{Offset: 1, Len: 4, Target: 0x401100}, {Offset: 7, Len: 4, Target: 0x49a000}}
	to := []Ref{{Offset: 1, Len: 4, Target: 0x401220}, {Offset: 7, Len: 4, Target: 0x49a004}}
	got, ok := Pairs(from, to)
	if !ok || got[0x401100] != 0x401220 || got[0x49a000] != 0x49a004 {
		t.Fatalf("pairs = %v ok=%v", got, ok)
	}
	// One target of the matched function mapped to two different ones in the twin: no consistent rename.
	clash := []Ref{{Offset: 1, Len: 4, Target: 0x401100}, {Offset: 7, Len: 4, Target: 0x401100}}
	if _, ok := Pairs(clash, to); ok {
		t.Fatal("an inconsistent mapping was accepted")
	}
}
