package gate

import (
	"bytes"
	"context"
	"encoding/binary"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

// le32 is a little-endian 32-bit value as four bytes.
func le32(v uint32) []byte {
	b := make([]byte, 4)
	binary.LittleEndian.PutUint32(b, v)
	return b
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

// selfCheck compiles (through the stub) an object with one function f and the module data, builds a target image from
// targetBlob (the function sits at 0x401000) and runs the gate with --max-masked 0.
func selfCheck(t *testing.T, code []byte, refs []x86fixture.SelfRef, mod *x86fixture.Module, targetBlob []byte, size, gap int) Verdict {
	t.Helper()
	cfg := workspace(t, targetBlob, "int f() { return 0; }")
	cfg.Function.Size, cfg.Function.Gap = size, gap
	obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@f$qv", Code: code, SelfRefs: refs}}, mod)
	v, err := Check(context.Background(), cfg, &stubRunner{object: obj})
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return v
}

// switchCode is a jump through a table that lies inside the function: the operand at 3 and the two entries at 7 and 11 are
// offsets in _TEXT, as the compiler leaves them. The case bodies start at 15.
func switchCode(operand, entry0, entry1 uint32) []byte {
	return cat([]byte{0xff, 0x24, 0x85}, le32(operand), le32(entry0), le32(entry1), []byte{0x33, 0xc0, 0xc3})
}

var switchRefs = []x86fixture.SelfRef{{Offset: 3, Segment: "_TEXT"}, {Offset: 7, Segment: "_TEXT"}, {Offset: 11, Segment: "_TEXT"}}

func TestASwitchTableInsideTheFunctionIsCheckedNotMasked(t *testing.T) {
	object := switchCode(7, 15, 15)
	want := switchCode(0x401007, 0x40100f, 0x40100f)
	v := selfCheck(t, object, switchRefs, nil, want, len(want), 0)
	if !v.Same || v.Masked != 0 || v.SelfSegment != 3 || !strings.Contains(v.Reason, "resolved 3 self-segment references") {
		t.Fatalf("verdict = %+v", v)
	}
	// A table entry that points at another place in the target: the verdict names the self-segment fault, not a byte.
	bad := switchCode(0x401007, 0x40100f, 0x401010)
	v = selfCheck(t, object, switchRefs, nil, bad, len(bad), 0)
	if v.Same || v.FirstDiff == nil || *v.FirstDiff != 11 || !strings.Contains(v.Reason, "self-segment") {
		t.Fatalf("wrong table entry: %+v", v)
	}
	// The operand of the jump points at the wrong table.
	bad = switchCode(0x40100b, 0x40100f, 0x40100f)
	if v = selfCheck(t, object, switchRefs, nil, bad, len(bad), 0); v.Same || v.FirstDiff == nil || *v.FirstDiff != 3 {
		t.Fatalf("wrong table address: %+v", v)
	}
	// The base the target was linked at does not matter, only that every reference agrees with where the function sits.
	moved := switchCode(0x401207, 0x40120f, 0x40120f)
	if v = selfCheck(t, object, switchRefs, nil, moved, len(moved), 0); v.Same {
		t.Fatalf("a table for another address matched: %+v", v)
	}
}

func TestASelfReferenceOutsideTheFunctionStaysMasked(t *testing.T) {
	// The entry points at offset 0x50, past the end of the 18-byte function: the gate cannot check what is there.
	object := switchCode(7, 0x50, 15)
	target := switchCode(0x401007, 0x401050, 0x40100f)
	v := selfCheck(t, object, switchRefs, nil, target, len(target), 0)
	if v.Same || v.Masked != 4 || v.SelfSegment != 2 || !strings.Contains(v.Reason, "masked bytes exceed") {
		t.Fatalf("verdict = %+v", v)
	}
	// A reference to a huge offset must not overflow into the function.
	object = switchCode(7, 0xfffffff0, 15)
	target = switchCode(0x401007, 0x400ff0, 0x40100f)
	if v = selfCheck(t, object, switchRefs, nil, target, len(target), 0); v.Same {
		t.Fatalf("a wrapped offset matched: %+v", v)
	}
}

func TestAFloatConstantAfterTheRetIsCheckedAndTheRetRuleAllowsIt(t *testing.T) {
	pi := []byte{0x6e, 0x86, 0x1b, 0xf0, 0xf9, 0x21, 0x09, 0x40}
	object := cat([]byte{0xdd, 0x05}, le32(7), []byte{0xc3}, pi)
	want := cat([]byte{0xdd, 0x05}, le32(0x401007), []byte{0xc3}, pi)
	refs := []x86fixture.SelfRef{{Offset: 2, Segment: "_TEXT"}}
	// An open function: the declared size is short of the gap, so the ret rule applies, and the bytes after the ret are data.
	v := selfCheck(t, object, refs, nil, want, len(want), 64)
	if !v.Same || v.SelfSegment != 1 || v.Masked != 0 {
		t.Fatalf("verdict = %+v", v)
	}
	// One byte of the constant differs in the target.
	other := bytes.Clone(want)
	other[10] ^= 1
	v = selfCheck(t, object, refs, nil, other, len(other), 64)
	if v.Same || v.FirstDiff == nil || *v.FirstDiff != 10 {
		t.Fatalf("a changed constant: %+v", v)
	}
	// The same bytes with no self-reference to the data still trip the rule: the relaxation is for covered constants only.
	plain := cat([]byte{0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3}, pi)
	v = selfCheck(t, plain, nil, nil, plain, len(plain), 64)
	if v.Same || !strings.Contains(v.Reason, "does not end in ret") {
		t.Fatalf("uncovered trailing bytes: %+v", v)
	}
	// And a reference to a place whose code before it does not end in ret does not relax it either.
	mid := cat([]byte{0xdd, 0x05}, le32(3), []byte{0x90, 0x90, 0x90, 0x90}, pi)
	midWant := cat([]byte{0xdd, 0x05}, le32(0x401003), []byte{0x90, 0x90, 0x90, 0x90}, pi)
	v = selfCheck(t, mid, refs, nil, midWant, len(midWant), 64)
	if v.Same || !strings.Contains(v.Reason, "does not end in ret") {
		t.Fatalf("a reference with no ret before the data: %+v", v)
	}
}

// stringCode pushes a string and returns; the operand at 1 is an offset in _DATA.
func stringCode(operand uint32) []byte { return cat([]byte{0x68}, le32(operand), []byte{0xc3}) }

var dataRefs = []x86fixture.SelfRef{{Offset: 1, Segment: "_DATA"}}

// stringTarget is the target image: the function, then the bytes the operand points at, from 0x401020.
func stringTarget(operand uint32, text string) []byte {
	blob := append(stringCode(operand), make([]byte, 0x20-6)...)
	return append(blob, text...)
}

func TestAStringLiteralMustBeInTheTargetAtTheAddressTheFunctionUses(t *testing.T) {
	mod := &x86fixture.Module{Data: []byte("ab\x00hello\x00")}
	object := stringCode(3) // "hello" at offset 3 of _DATA
	v := selfCheck(t, object, dataRefs, mod, stringTarget(0x401020, "hello\x00"), 6, 0)
	if !v.Same || v.SelfSegment != 1 || v.Masked != 0 || !strings.Contains(v.Reason, "resolved 1 self-segment references") {
		t.Fatalf("verdict = %+v", v)
	}
	// One letter of the string differs in the target.
	v = selfCheck(t, object, dataRefs, mod, stringTarget(0x401020, "hellp\x00"), 6, 0)
	if v.Same || v.FirstDiff == nil || *v.FirstDiff != 1 || !strings.Contains(v.Reason, "string") {
		t.Fatalf("a changed string: %+v", v)
	}
	// The target string is longer: the NUL must be where the object's is.
	v = selfCheck(t, object, dataRefs, mod, stringTarget(0x401020, "helloo\x00"), 6, 0)
	if v.Same {
		t.Fatalf("a longer string matched: %+v", v)
	}
	// The operand points outside the image.
	v = selfCheck(t, object, dataRefs, mod, stringTarget(0x500000, "hello\x00"), 6, 0)
	if v.Same || v.FirstDiff == nil || *v.FirstDiff != 1 {
		t.Fatalf("an operand outside the image: %+v", v)
	}
	// KNOWN WEAKNESS: the same text anywhere in the target matches, even at an address other than the original's. The
	// layout of the data segment is checked by the link and stitch steps, not here.
	elsewhere := append(stringCode(0x401030), make([]byte, 0x30-6)...)
	elsewhere = append(elsewhere, "hello"+string(rune(0))...)
	if v = selfCheck(t, object, dataRefs, mod, elsewhere, 6, 0); !v.Same {
		t.Fatalf("the documented weakness no longer holds: %+v", v)
	}
}

func TestAStringTheGateCannotCheckStaysMasked(t *testing.T) {
	// The reference is not a string the gate can delimit, and the object supplies no bytes at the offset: nothing to compare.
	v := selfCheck(t, stringCode(3), dataRefs, &x86fixture.Module{Data: []byte("hi\x00")}, stringTarget(0x401020, "hello\x00"), 6, 0)
	if v.Same || v.Masked != 4 || !strings.Contains(v.Reason, "masked bytes exceed") {
		t.Errorf("an offset past the data: %+v", v)
	}
	// Data that is not a string is compared as a data table, which needs an initialised data section; these targets keep the
	// text in code, so the verdict is DIFFERENT and names the table (see datatable_test.go for the table rules).
	cases := map[string]*x86fixture.Module{
		"no NUL before the end of the data": {Data: []byte("ab\x00hello")},
		"an empty string":                   {Data: []byte("ab\x00\x00hello\x00")},
		"bytes that are not text":           {Data: []byte("ab\x00\x01\x02\x03\x00")},
	}
	for name, mod := range cases {
		v := selfCheck(t, stringCode(3), dataRefs, mod, stringTarget(0x401020, "hello\x00"), 6, 0)
		if v.Same || !strings.Contains(v.Reason, "data table") {
			t.Errorf("%s: %+v", name, v)
		}
	}
	// The same fixup is accepted as masked when the project allows masking.
	cfg := workspace(t, stringTarget(0x401020, "hello\x00"), "int f() { return 0; }")
	cfg.Function.Size, cfg.MaxMasked = 6, 4
	obj := x86fixture.OMFModule([]x86fixture.Func{{Name: "@f$qv", Code: stringCode(9), SelfRefs: dataRefs}},
		&x86fixture.Module{Data: []byte("hi\x00")})
	if v, err := Check(context.Background(), cfg, &stubRunner{object: obj}); err != nil || !v.Same || v.Masked != 4 {
		t.Fatalf("with masking allowed: %+v, %v", v, err)
	}
}

func TestAStaticInTheBSSOrAnInitialisedTableStaysMasked(t *testing.T) {
	code := cat([]byte{0xa1}, le32(0), []byte{0xc3})
	target := cat([]byte{0xa1}, le32(0x405000), []byte{0xc3})
	v := selfCheck(t, code, []x86fixture.SelfRef{{Offset: 1, Segment: "_BSS"}}, &x86fixture.Module{BSS: 4}, target, 6, 0)
	if v.Same || v.Masked != 4 || v.SelfSegment != 0 {
		t.Fatalf("a BSS reference: %+v", v)
	}
}

func TestARelativeSelfReferenceStaysMasked(t *testing.T) {
	// A call to another place in the module's code is relative; the gate does not check where it lands.
	code := cat([]byte{0xe8}, le32(3), []byte{0xc3})
	target := cat([]byte{0xe8}, le32(0x401003), []byte{0xc3}) // what an absolute reference to offset 3 would hold
	v := selfCheck(t, code, []x86fixture.SelfRef{{Offset: 1, Segment: "_TEXT", Rel: true}}, nil, target, 6, 0)
	if v.Same || v.Masked != 4 || v.SelfSegment != 0 {
		t.Fatalf("verdict = %+v", v)
	}
}

func TestAStringCoveredByAFixupIsNotALiteral(t *testing.T) {
	seg := &object.Segment{Name: "_DATA", Class: "DATA", Data: []byte("abc\x00"), Mask: []bool{false, true, false, false}}
	if text, ok := literalAt(seg, 0); ok {
		t.Fatalf("a string with a linker-filled byte was taken as a literal: %q", text)
	}
	seg.Mask[1] = false
	if text, ok := literalAt(seg, 0); !ok || string(text) != "abc\x00" {
		t.Fatalf("literalAt = %q, %v", text, ok)
	}
	seg.Mask[3] = true // the terminator itself is not the object's to supply
	if _, ok := literalAt(seg, 0); ok {
		t.Fatal("a terminator covered by a fixup was accepted")
	}
}

func TestAReferenceToOtherCodeOfTheModuleIsNotChecked(t *testing.T) {
	obj := &object.Object{Segments: []*object.Segment{{Name: "_TEXT", Code: true}, {Name: "_TEXT2", Code: true}}}
	f := object.Function{Segment: 0, Offset: 0, Bytes: cat([]byte{0xa1}, le32(2), []byte{0xc3, 0xc3, 0xc3})}
	fx := object.Fixup{Offset: 1, Width: 4, TargetSegment: 2}
	target := cat([]byte{0xa1}, le32(0x401002), []byte{0xc3, 0xc3, 0xc3})
	if outcome := checkSelfSegment(obj, f, fx, Function{Address: 0x401000}, nil, target, symbolResolver{}, newDataTables()).outcome; outcome != selfSkip {
		t.Fatalf("outcome = %v, want selfSkip: a reference into another code segment is not the function's own", outcome)
	}
	fx.TargetSegment = 1
	if outcome := checkSelfSegment(obj, f, fx, Function{Address: 0x401000}, nil, target, symbolResolver{}, newDataTables()).outcome; outcome != selfOK {
		t.Fatalf("a reference into its own segment: outcome = %v", outcome)
	}
}

func TestAConstantAlignedAfterTheRetStillRelaxesTheRule(t *testing.T) {
	// Real Borland output aligns a float to four bytes: ret, one pad byte of zero, then the 0.5f constant.
	object := cat([]byte{0xd8, 0x05}, le32(9), []byte{0x5d, 0xc3, 0x00, 0x00, 0x00, 0x00, 0x3f})
	want := cat([]byte{0xd8, 0x05}, le32(0x401009), []byte{0x5d, 0xc3, 0x00, 0x00, 0x00, 0x00, 0x3f})
	refs := []x86fixture.SelfRef{{Offset: 2, Segment: "_TEXT"}}
	if v := selfCheck(t, object, refs, nil, want, len(want), 64); !v.Same {
		t.Fatalf("a constant after one pad byte: %+v", v)
	}
	// Four pad bytes are more than alignment needs: the bytes before the constant are not a function end.
	object = cat([]byte{0xd8, 0x05}, le32(13), []byte{0x5d, 0xc3, 0, 0, 0, 0, 0, 0, 0x3f})
	want = cat([]byte{0xd8, 0x05}, le32(0x40100d), []byte{0x5d, 0xc3, 0, 0, 0, 0, 0, 0, 0x3f})
	if v := selfCheck(t, object, refs, nil, want, len(want), 64); v.Same || !strings.Contains(v.Reason, "does not end in ret") {
		t.Fatalf("too much padding: %+v", v)
	}
}

func TestAReferenceToAnotherFunctionOfTheSegmentIsCheckedByTheSymbolMap(t *testing.T) {
	obj := &object.Object{
		Segments: []*object.Segment{{Name: "_TEXT", Code: true}},
		Publics:  []object.Public{{Name: "@f$qv", Segment: 0, Offset: 0}, {Name: "@g$qv", Segment: 0, Offset: 16}},
	}
	code := cat([]byte{0xb8}, le32(16), []byte{0xc3})
	f := object.Function{Segment: 0, Offset: 0, Bytes: code}
	fx := object.Fixup{Offset: 1, Width: 4, TargetSegment: 1}
	fn := Function{Address: 0x401000}
	target := cat([]byte{0xb8}, le32(0x402000), []byte{0xc3})
	check := func(syms symbolResolver, fix object.Fixup) selfOutcome {
		return checkSelfSegment(obj, f, fix, fn, nil, target, syms, newDataTables()).outcome
	}
	if got := check(symbolResolver{explicit: map[string]uint32{"@g$qv": 0x402000}}, fx); got != selfOK {
		t.Fatalf("the placed function: outcome = %v, want selfOK", got)
	}
	if got := check(symbolResolver{explicit: map[string]uint32{"@g$qv": 0x402010}}, fx); got != selfBad {
		t.Fatalf("another address: outcome = %v, want selfBad", got)
	}
	if got := check(symbolResolver{}, fx); got != selfSkip {
		t.Fatalf("a function the map does not hold: outcome = %v, want selfSkip", got)
	}
	// Two publics at one offset (an alias): the reference is right when any placed name agrees with the target.
	obj.Publics = append(obj.Publics, object.Public{Name: "@alias$qv", Segment: 0, Offset: 16})
	both := symbolResolver{explicit: map[string]uint32{"@g$qv": 0x402010, "@alias$qv": 0x402000}}
	if got := check(both, fx); got != selfOK {
		t.Fatalf("an alias that agrees: outcome = %v, want selfOK", got)
	}
	neither := symbolResolver{explicit: map[string]uint32{"@g$qv": 0x402010, "@alias$qv": 0x402020}}
	if got := check(neither, fx); got != selfBad {
		t.Fatalf("no alias agrees: outcome = %v, want selfBad", got)
	}
	obj.Publics = obj.Publics[:2]
	// Inside another function, where no public starts.
	inside := fx
	inside.Displacement = 4
	if got := check(symbolResolver{explicit: map[string]uint32{"@g$qv": 0x402000}}, inside); got != selfSkip {
		t.Fatalf("no public at the offset: outcome = %v, want selfSkip", got)
	}
}
