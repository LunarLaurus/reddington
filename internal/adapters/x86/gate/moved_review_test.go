package gate

import (
	"context"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// The tests in this file try to make the comparison that follows moved blocks accept an object that does not run the
// target's instructions. Each target below is not what the object would become, whatever the layout, so each verdict must
// be a difference.

// movedRefused fails the test when the comparison that follows moved blocks accepts c, or refuses it for another reason than
// the one that says names.
func movedRefused(t *testing.T, name, says string, c movedCase) {
	t.Helper()
	var v Verdict
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("%s: the comparison panicked: %v", name, r)
			}
		}()
		v = movedCheck(t, c, true)
	}()
	_, walk, _ := strings.Cut(v.Reason, "following moved blocks: ")
	if v.Moved || !strings.Contains(walk, says) {
		t.Errorf("%s: verdict %+v, want a walk that says %q", name, v, says)
	}
}

// static is a static label of the fixture: a place in the function that a reference can name.
func static(name string, refs []x86fixture.Ref, code ...byte) x86fixture.Func {
	return x86fixture.Func{Name: name, Static: true, Refs: refs, Code: code}
}

func TestAReferenceIntoTheFunctionThatNoJumpTableUsesIsADifference(t *testing.T) {
	// mov eax, offset L; L: ret. The target loads another address, which nothing compares.
	fn := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0xb8, 0, 0, 0, 0},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "$L"}}}
	target := make([]byte, 0x90)
	put(target, 0, 0xb8, 0x78, 0x56, 0x34, 0x12, 0xc3)
	movedRefused(t, "an unused reference", "no jump table uses it", movedCase{fn: fn, labels: []x86fixture.Func{static("$L", nil, 0xc3)}, target: target})
}

func TestASecondIndexLoadThatJoinsAPairedTableJumpIsADifference(t *testing.T) {
	// test ecx,ecx; je B; mov cl,[eax+I]; jmp J; B: mov cl,[eax+I]; J: jmp [ecx*4+T]; then the cases and the tables. The
	// second load reaches the table jump that the first one already paired, so its operand is never compared on its own.
	fn := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{
		0x85, 0xc9, 0x74, 0x08,
		0x8a, 0x88, 0, 0, 0, 0, 0xeb, 0x06,
		0x8a, 0x88, 0, 0, 0, 0,
		0xff, 0x24, 0x8d, 0, 0, 0, 0},
		Refs: []x86fixture.Ref{{Offset: 6, Symbol: "$I"}, {Offset: 14, Symbol: "$I"}, {Offset: 21, Symbol: "$T"}}}
	labels := []x86fixture.Func{
		static("$L0", nil, 0x40, 0xc3),
		static("$L1", nil, 0x48, 0xc3),
		static("$T", []x86fixture.Ref{{Offset: 0, Symbol: "$L0"}, {Offset: 4, Symbol: "$L1"}}, 0, 0, 0, 0, 0, 0, 0, 0),
		static("$I", nil, 0, 1, 1, 0),
	}
	// The layout is the object's, linked at 0x401000: L0 at 25, L1 at 27, T at 29, I at 37. Only the second load differs.
	target := make([]byte, 0x90)
	put(target, 0, 0x85, 0xc9, 0x74, 0x08, 0x8a, 0x88)
	put(target, 6, le32(0x401025)...)
	put(target, 10, 0xeb, 0x06, 0x8a, 0x88)
	put(target, 14, le32(0x12345678)...)
	put(target, 18, 0xff, 0x24, 0x8d)
	put(target, 21, le32(0x40101d)...)
	put(target, 25, 0x40, 0xc3, 0x48, 0xc3)
	put(target, 29, le32(0x401019)...)
	put(target, 33, le32(0x40101b)...)
	put(target, 37, 0, 1, 1, 0)
	movedRefused(t, "a second load", "no jump table uses it", movedCase{fn: fn, labels: labels, target: target})
}

func TestATailJumpGoesWhereTheWholeFixupSays(t *testing.T) {
	sym := "?fn_00401080@@YAHXZ"
	// test ecx,ecx; je +0; jmp fn_00401080, so that the jump is not at the entry; the target has the long form of the je.
	tail := func(rel bool, addend byte) x86fixture.Func {
		return x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x85, 0xc9, 0x74, 0x00, 0xe9, addend, 0, 0, 0},
			Refs: []x86fixture.Ref{{Offset: 5, Symbol: sym, Rel: rel}}}
	}
	target := make([]byte, 0x90)
	put(target, 0, 0x85, 0xc9, 0x0f, 0x84, 0, 0, 0, 0, 0xe9)
	rel32(target, 9, 0x80)
	// The object jumps to fn_00401080+4: the addend in the field is part of where it goes.
	movedRefused(t, "an addend", "0x00401080 differs", movedCase{fn: tail(true, 4), target: target})
	// An absolute fixup in a relative jump does not go to the symbol at all.
	movedRefused(t, "an absolute fixup", "0x00401080 differs", movedCase{fn: tail(false, 0), target: target})
	// The right jump is still accepted, so the two refusals above are about the fixup and not about the case.
	short := make([]byte, 0x90) // the tool shortened the jump: the plain comparison fails, the walk does not
	put(short, 0, 0x85, 0xc9, 0x0f, 0x84, 0, 0, 0, 0, 0xeb, 0x76)
	if v := movedCheck(t, movedCase{fn: tail(true, 0), target: short, size: 10}, true); !v.Moved {
		t.Errorf("the right tail jump: verdict %+v", v)
	}
}

func TestACallWithoutARelocationInAMovedBlockIsADifference(t *testing.T) {
	// test ecx,ecx; je L; ret; L: call M; ret, where M is the first ret. In the target L moved to far and the call kept its
	// displacement, so it reaches the byte before far, which is not the ret.
	fn := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x85, 0xc9, 0x74, 0x01, 0xc3, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xc3}}
	target := make([]byte, 0x90)
	put(target, 0, 0x85, 0xc9, 0x0f, 0x84)
	rel32(target, 4, far)
	put(target, 8, 0xc3)
	put(target, far, 0xe8, 0xfa, 0xff, 0xff, 0xff, 0xc3)
	movedRefused(t, "a call without a relocation", "has no relocation", movedCase{fn: fn, target: target})
}

func TestAPointerIntoTheFunctionFromItsDataIsADifference(t *testing.T) {
	// mov eax, offset D; test ecx,ecx; je L; ret; L: inc eax; ret. D holds four literal bytes and a pointer to L. In the
	// target L moved to far, but D still points where L would lie had nothing moved: into the middle of the jump.
	code := []byte{0xb8, 0, 0, 0, 0, 0x85, 0xc9, 0x74, 0x01, 0xc3, 0x40, 0xc3}
	data := []byte{0xff, 0xff, 0xff, 0xff, 10, 0, 0, 0}
	mod := &x86fixture.Module{Data: data, Refs: []x86fixture.DataRef{{Offset: 4, Segment: "_TEXT"}}}
	text := make([]byte, 0x90)
	put(text, 0, 0xb8)
	put(text, 1, le32(0x402000)...)
	put(text, 5, 0x85, 0xc9, 0x0f, 0x84)
	rel32(text, 9, far)
	put(text, 13, 0xc3)
	put(text, far, 0x40, 0xc3)
	image := cat([]byte{0xff, 0xff, 0xff, 0xff}, le32(0x40100a))

	cfg := workspace(t, text, "int f() { return 0; }")
	if err := os.WriteFile("target.exe", x86fixture.PEWithData(0x400000, text, image), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function.Size, cfg.SymbolsFromNames, cfg.MovedBlocks = len(code), true, true
	obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@fn_00401000$qv", Code: code,
		SelfRefs: []x86fixture.SelfRef{{Offset: 1, Segment: "_DATA"}}}}, mod)
	v, err := Check(context.Background(), cfg, &stubRunner{object: obj})
	if err != nil {
		t.Fatal(err)
	}
	if v.Same || v.Moved || !strings.Contains(v.Reason, "refers into the function under test") {
		t.Errorf("a pointer to where a moved block would lie: verdict %+v", v)
	}
}

func TestAnIndexTableBeforeTheFunctionIsADifference(t *testing.T) {
	// The byte table lies before the function in its section, so its offset from the function's start is negative.
	c := switchy(switched())
	c.fn.Refs[0].Symbol = "$D"
	cfg := workspace(t, c.target, "int f();")
	cfg.ObjFormat, cfg.Function.Flags, cfg.SymbolsFromNames, cfg.MovedBlocks = "coff", "/O2", true, true
	funcs := append([]x86fixture.Func{static("$D", nil, 0, 1), c.fn}, c.labels...)
	cfg.Function.Size = 0
	for _, f := range funcs[1:] {
		cfg.Function.Size += len(f.Code)
	}
	var v Verdict
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Errorf("the comparison panicked: %v", r)
			}
		}()
		var err error
		if v, err = Check(context.Background(), cfg, &stubRunner{object: x86fixture.COFF(funcs)}); err != nil {
			t.Fatal(err)
		}
	}()
	if v.Same || v.Moved || !strings.Contains(v.Reason, "outside the function") {
		t.Errorf("verdict %+v", v)
	}
}

func TestAJumpWithAnotherOperandSizeIsNotFollowed(t *testing.T) {
	ret := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0xc3}}
	// 66 eb: the processor cuts the destination to 16 bits, so this jump does not reach the ret at far.
	target := make([]byte, 0x90)
	put(target, 0, 0x66, 0xeb, far-3)
	put(target, far, 0xc3)
	movedRefused(t, "a 16-bit jump in the target", "operand or address size", movedCase{fn: ret, target: target})
	// The same in the object: its jump would not reach its own ret either.
	jumps := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x66, 0xeb, 0x01, 0xcc, 0xc3}}
	movedRefused(t, "a 16-bit jump in the object", "operand or address size", movedCase{fn: jumps, target: cat([]byte{0xc3}, make([]byte, 0x8f))})
	// loop counts in ecx, and with the 67 prefix in cx: the same op, another instruction.
	loop := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0xe2, 0x01, 0xc3, 0xc3}}
	movedRefused(t, "a loop that counts in cx", "0x00401000 differs", movedCase{fn: loop, target: cat([]byte{0x67, 0xe2, 0x01, 0xc3, 0xc3}, make([]byte, 0x8b))})
}

func TestATargetThatStartsWithAJumpIsADifference(t *testing.T) {
	// The function at 0x401000 is only a jump to a copy of branchy's moved layout at 0x401010: followed, branchy's source
	// would be SAME-MOVED at 0x401000 and at every other address that jumps there.
	target := make([]byte, 0x90)
	put(target, 0, 0xeb, 0x0e)
	put(target, 0x10, 0x85, 0xc9, 0x0f, 0x84)
	rel32(target, 0x14, far)
	put(target, 0x18, 0xb8, 1, 0, 0, 0, 0xc3)
	put(target, far, 0xe8, 0, 0, 0, 0, 0x33, 0xc0, 0xc3)
	rel32(target, far+1, 0x80)
	movedRefused(t, "a jump at the entry", "starts with a jump", movedCase{fn: branchy(), target: target})
	// A tail jump at the entry is still the object's own jump, not one the walk follows.
	if v := movedCheck(t, movedCase{fn: x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0xe9, 0, 0, 0, 0},
		Refs: []x86fixture.Ref{{Offset: 1, Symbol: "?fn_00401080@@YAHXZ", Rel: true}}},
		target: cat([]byte{0xeb, 0x7e}, make([]byte, 0x8e)), size: 2}, true); !v.Moved {
		t.Errorf("a shortened tail jump at the entry: verdict %+v", v)
	}
}

func TestTargetCodeInTheListedSizeThatTheWalkNeverReachesIsADifference(t *testing.T) {
	// movedAway's hot part is 14 bytes. Listed at 16, its last two bytes must be padding: here they are inc eax; ret, code
	// of the target that branchy's source never reaches, so the source would equal only part of the function.
	unreached := movedAway()
	put(unreached, 14, 0x40, 0xc3)
	movedRefused(t, "code after the hot part", "is neither compared, a followed jump nor padding",
		movedCase{fn: branchy(), target: unreached, size: 16})
	// The same two bytes as int3 padding, and the jump the tool added (the second case), are part of the listed size.
	padded := movedAway()
	put(padded, 14, 0xcc, 0xcc)
	joined := movedAway()
	put(joined, 13, 0xe9, 0, 0, 0, 0)
	rel32(joined, 14, 0x60)
	put(joined, 0x60, 0xc3)
	for name, c := range map[string]movedCase{
		"padding":                       {fn: branchy(), target: padded, size: 16},
		"a jump that the walk followed": {fn: branchy(), target: joined, size: 18},
	} {
		if v := movedCheck(t, c, true); !v.Moved {
			t.Errorf("%s: verdict %+v", name, v)
		}
	}
}

// TestTheShapesOfControlFlowTheWalkRefuses confirms limits the walk already keeps; the first is equivalent code that it
// refuses all the same, because a block has one counterpart.
func TestTheShapesOfControlFlowTheWalkRefuses(t *testing.T) {
	loop := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x40, 0x75, 0xfd, 0xc3}} // L: inc eax; jne L; ret
	backToACopy := make([]byte, 0x90)                                                // the jump back reaches a copy of L
	put(backToACopy, 0, 0x40, 0x0f, 0x85)
	rel32(backToACopy, 3, far)
	put(backToACopy, 7, 0xc3)
	put(backToACopy, far, 0x40, 0x0f, 0x85)
	rel32(backToACopy, far+3, far)
	put(backToACopy, far+7, 0xc3)

	jecxz := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0xe3, 0x01, 0x40, 0xc3}} // jecxz L; inc eax; L: ret
	asJne := make([]byte, 0x90)                                                       // jecxz has no inverse
	put(asJne, 0, 0x75, 0x01, 0xc3, 0x40, 0xc3)

	// The targets below hold the long form of the object's je +0 or je +1, so that the plain comparison fails and the walk runs.
	longJe := func(code ...byte) []byte {
		c := make([]byte, 0x90)
		put(c, 0, 0x85, 0xc9, 0x0f, 0x84, 0, 0, 0, 0)
		put(c, 8, code...)
		return c
	}
	endsInAJump := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x85, 0xc9, 0x74, 0x01, 0xc3}} // je past the end

	cut := x86fixture.Func{Name: "?f@@YAHXZ", Code: []byte{0x85, 0xc9, 0x74, 0x00, 0xb8, 1, 0}} // mov eax, imm32 cut short

	runsOn := x86fixture.Func{Name: "?f@@YAHXZ", Refs: []x86fixture.Ref{{Offset: 5, Symbol: "?fn_00401080@@YAHXZ", Rel: true}},
		Code: []byte{0x85, 0xc9, 0x74, 0x00, 0xe8, 0, 0, 0, 0}} // call fn_00401080, then nothing: the target runs on
	callThenMore := longJe(0xe8, 0, 0, 0, 0, 0xc3)
	rel32(callThenMore, 9, 0x80)

	for name, c := range map[string]struct {
		movedCase
		says string
	}{
		"a loop whose back edge reaches a copy":      {movedCase{fn: loop, target: backToACopy}, "also equals 0x00401000"},
		"jecxz turned into jne":                      {movedCase{fn: jecxz, target: asJne}, "0x00401000 differs"},
		"a conditional jump past the function's end": {movedCase{fn: endsInAJump, target: longJe(0xc3, 0xc3)}, "leaves the function"},
		"a function that ends inside an instruction": {movedCase{fn: cut, target: longJe(0xb8, 1, 0, 0, 0, 0xc3)}, "0x00401008 differs"},
		"code that runs on after the object's end":   {movedCase{fn: runsOn, target: callThenMore}, "runs off its end"},
	} {
		movedRefused(t, name, c.says, c.movedCase)
	}
}
