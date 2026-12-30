package gate

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

const (
	tImage   = 0x401000
	tDtorAt  = 0x401100
	tBaseAt  = 0x401200
	dtorName = "@Dc@$bdtr$qv"
	baseName = "@Base@$bdtr$qv"
)

var (
	dtorBytes = []byte{0x55, 0x8b, 0xec, 0x83, 0xc4, 0xf8, 0x5d, 0xc3}
	baseBytes = []byte{0x55, 0x8b, 0xec, 0x5d, 0xc3, 0x90, 0x90, 0x90}
)

// callerOf returns the 10 bytes of a function that calls the symbol at target from address from: push ebp; mov ebp,esp; call
// rel32; pop ebp; ret. rel32 is what the linker would write.
func callerOf(from, target uint32) []byte {
	rel := target - (from + 4 + 4)
	return []byte{0x55, 0x8b, 0xec, 0xe8, byte(rel), byte(rel >> 8), byte(rel >> 16), byte(rel >> 24), 0x5d, 0xc3}
}

// inlineObject is an object holding function f, which calls dtorName, and the communal code segments the compiler writes for
// its own inline functions. The fixup bytes in the object are zero, as the compiler leaves them.
func inlineObject(extra ...*object.Segment) *object.Object {
	call := callerOf(0, 0)
	for i := 4; i < 8; i++ {
		call[i] = 0
	}
	mask := make([]bool, len(call))
	for i := 4; i < 8; i++ {
		mask[i] = true
	}
	segs := []*object.Segment{{
		Name: "_TEXT", Class: "CODE", Code: true, Length: uint32(len(call)), Data: call, Mask: mask,
		Fixups: []object.Fixup{{Offset: 4, Width: 4, Relative: true, Symbol: dtorName}},
	}}
	segs = append(segs, extra...)
	return &object.Object{Format: "omf", Segments: segs, Publics: []object.Public{{Name: "@f$qv", Segment: 0, Offset: 0}}}
}

func communalSeg(name string, data []byte, fixups ...object.Fixup) *object.Segment {
	mask := make([]bool, len(data))
	for _, fx := range fixups {
		for i := 0; i < fx.Width; i++ {
			mask[int(fx.Offset)+i] = true
		}
	}
	return &object.Segment{Name: name, Code: true, Communal: true, Length: uint32(len(data)), Data: data, Mask: mask, Fixups: fixups}
}

// targetImage places the function at tImage, the destructor at tDtorAt and the base destructor at tBaseAt.
func targetImage(t *testing.T, dtor, base []byte) (*pe.Image, []byte) {
	t.Helper()
	data := make([]byte, 0x300)
	fn := callerOf(tImage, tDtorAt)
	copy(data, fn)
	copy(data[tDtorAt-tImage:], dtor)
	copy(data[tBaseAt-tImage:], base)
	img, err := pe.Parse(x86fixture.PE(0x400000, data))
	if err != nil {
		t.Fatal(err)
	}
	return img, fn
}

func inlineFunction() Function {
	return Function{Name: "f", Source: "f.cpp", Address: tImage, Size: 10, Flags: "-3"}
}

func resolver() symbolResolver {
	return symbolResolver{explicit: map[string]uint32{dtorName: tDtorAt, baseName: tBaseAt}}
}

func TestAnInlineFunctionTheObjectDefinesIsComparedWithTheTargetAtTheMappedAddress(t *testing.T) {
	img, target := targetImage(t, dtorBytes, nil)
	v, err := compare(inlineObject(communalSeg(dtorName, dtorBytes)), inlineFunction(), img, target, 0, resolver())
	if err != nil || !v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if !strings.Contains(v.Reason, "1 inline function") || !strings.Contains(v.Reason, "8 bytes") {
		t.Fatalf("the reason must say what was compared: %q", v.Reason)
	}
}

func TestADifferingInlineFunctionIsFoundAndNamedWithoutRepeatingTheTarget(t *testing.T) {
	other := append([]byte(nil), dtorBytes...)
	other[3] = 0x42
	img, target := targetImage(t, other, nil)
	v, err := compare(inlineObject(communalSeg(dtorName, dtorBytes)), inlineFunction(), img, target, 0, resolver())
	if err != nil || v.Same {
		t.Fatalf("verdict = %+v, err = %v, want a mismatch", v, err)
	}
	for _, want := range []string{"0x00401100", dtorName, "byte 3"} {
		if !strings.Contains(v.Reason, want) {
			t.Errorf("the reason %q should mention %q", v.Reason, want)
		}
	}
	if strings.Contains(strings.ToLower(v.Reason), "0x42") || strings.Contains(v.Reason, "66") {
		t.Errorf("the reason must not spell the target's bytes: %q", v.Reason)
	}
	if v.Distance == nil {
		t.Error("a mismatch carries a distance")
	}
}

func TestACalleeTheObjectDoesNotDefineIsStillOnlyAnAddressCheck(t *testing.T) {
	img, target := targetImage(t, []byte{0xde, 0xad, 0xbe, 0xef, 0x01, 0x02, 0x03, 0x04}, nil)
	v, err := compare(inlineObject(), inlineFunction(), img, target, 0, resolver())
	if err != nil || !v.Same {
		t.Fatalf("an external function is checked by its address only: %+v, %v", v, err)
	}
	if strings.Contains(v.Reason, "inline function") {
		t.Fatalf("nothing was compared inside it: %q", v.Reason)
	}
}

func TestInlineFunctionsThatCallEachOtherAreFollowedAndChecked(t *testing.T) {
	// dtor calls the base destructor, which the object also defines.
	dtorCall := append([]byte(nil), 0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3)
	targetDtor := callerOf(tDtorAt, tBaseAt)
	fx := object.Fixup{Offset: 4, Width: 4, Relative: true, Symbol: baseName}
	good := inlineObject(communalSeg(dtorName, dtorCall, fx), communalSeg(baseName, baseBytes))
	img, target := targetImage(t, targetDtor, baseBytes)
	v, err := compare(good, inlineFunction(), img, target, 0, resolver())
	if err != nil || !v.Same || !strings.Contains(v.Reason, "2 inline functions") {
		t.Fatalf("two levels: %+v, %v", v, err)
	}
	want := []InlineProof{{Name: baseName, Address: tBaseAt, Size: len(baseBytes)}, {Name: dtorName, Address: tDtorAt, Size: len(dtorCall)}}
	if len(v.Inline) != 2 || v.Inline[0] != want[0] || v.Inline[1] != want[1] {
		t.Fatalf("the proofs are each inline function once, the callee first: %+v", v.Inline)
	}
	wrongBase := append([]byte(nil), baseBytes...)
	wrongBase[4] = 0xcc
	img, target = targetImage(t, targetDtor, wrongBase)
	v, err = compare(good, inlineFunction(), img, target, 0, resolver())
	if err != nil || v.Same || !strings.Contains(v.Reason, baseName) {
		t.Fatalf("a difference one level down must be found and named: %+v, %v", v, err)
	}
}

func TestAnInlineFunctionThatCallsItselfDoesNotLoopForever(t *testing.T) {
	loop := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	self := object.Fixup{Offset: 4, Width: 4, Relative: true, Symbol: dtorName}
	img, target := targetImage(t, callerOf(tDtorAt, tDtorAt), nil)
	if v, err := compare(inlineObject(communalSeg(dtorName, loop, self)), inlineFunction(), img, target, 0, resolver()); err != nil || !v.Same {
		t.Fatalf("a cycle is checked once: %+v, %v", v, err)
	}
}

func TestAnInlineFunctionWithAnUnresolvableReferenceCountsItsBytesAsMasked(t *testing.T) {
	body := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	unknown := object.Fixup{Offset: 4, Width: 4, Relative: true, Symbol: "@Unknown$qv"}
	obj := inlineObject(communalSeg(dtorName, body, unknown))
	img, target := targetImage(t, callerOf(tDtorAt, 0x401000), nil)
	if v, err := compare(obj, inlineFunction(), img, target, 0, resolver()); err != nil || v.Same {
		t.Fatalf("an unresolved reference may not pass at --max-masked 0: %+v, %v", v, err)
	}
	v, err := compare(obj, inlineFunction(), img, target, 4, resolver())
	if err != nil || !v.Same || v.Masked != 4 {
		t.Fatalf("with room for the masked bytes it is the same, and says how many: %+v, %v", v, err)
	}
	if len(v.Inline) != 1 || v.Inline[0].Masked != 4 {
		t.Fatalf("the proof says how many of its bytes were masked: %+v", v.Inline)
	}
}

// A fixup inside inline code with no symbol (one into a segment of the module, as a type record has) is masked too, and the
// reason says where it is, so the author can see that no name is missing from the map.
func TestAnInlineFixupWithoutASymbolIsNamedInTheReason(t *testing.T) {
	body := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	// A relative fixup into the module's code is not placed: where it lands is not checked.
	toData := object.Fixup{Offset: 4, Width: 4, TargetSegment: 1, Relative: true}
	obj := inlineObject(communalSeg(dtorName, body, toData))
	img, target := targetImage(t, callerOf(tDtorAt, 0x401000), nil)
	v, err := compare(obj, inlineFunction(), img, target, 0, resolver())
	want := "the inline code " + dtorName + " has a fixup at byte 4 into the module's segment _TEXT, which the gate cannot place"
	if err != nil || v.Same || !strings.Contains(v.Reason, want) {
		t.Fatalf("reason %q, %v", v.Reason, err)
	}
}

// A type descriptor Borland writes holds the address of the class's destructor, an absolute fixup into the module's own code.
// The function under test fixes where that code segment sits in the target, so the pointer is checked, not masked.
func TestAnInlinePointerIntoTheFunctionsOwnCodeSegmentIsChecked(t *testing.T) {
	// The descriptor-like body holds, at byte 4, the offset 2 of _TEXT: the linker writes tImage+2 there.
	body := []byte{0x55, 0x8b, 0xec, 0xe8, 2, 0, 0, 0, 0x5d, 0xc3}
	toCode := object.Fixup{Offset: 4, Width: 4, TargetSegment: 1}
	obj := inlineObject(communalSeg(dtorName, body, toCode))
	linked := append([]byte(nil), body...)
	copy(linked[4:], le32(tImage+2))
	img, target := targetImage(t, linked, nil)
	v, err := compare(obj, inlineFunction(), img, target, 0, resolver())
	if err != nil || !v.Same || v.Masked != 0 {
		t.Fatalf("a pointer to the right place: %+v, %v", v, err)
	}
	copy(linked[4:], le32(tImage+6))
	img, target = targetImage(t, linked, nil)
	v, err = compare(obj, inlineFunction(), img, target, 0, resolver())
	if err != nil || v.Same || !strings.Contains(v.Reason, "segment _TEXT") {
		t.Fatalf("a pointer to the wrong place: %+v, %v", v, err)
	}
}

// The object lays its functions out its own way while the file does not hold every one between them. A pointer into the
// code segment that names the start of another function is right when the target holds that function's mapped address.
func TestAnInlinePointerToAnotherFunctionOfTheSegmentFollowsTheSymbolMap(t *testing.T) {
	const gName = "@g$qv"
	body := []byte{0x55, 0x8b, 0xec, 0xe8, 16, 0, 0, 0, 0x5d, 0xc3}
	obj := inlineObject(communalSeg(dtorName, body, object.Fixup{Offset: 4, Width: 4, TargetSegment: 1}))
	obj.Publics = append(obj.Publics, object.Public{Name: gName, Segment: 0, Offset: 16})
	text := obj.Segments[0]
	text.Data = append(text.Data, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0xc3)
	text.Mask, text.Length = append(text.Mask, make([]bool, 7)...), 17
	linked := append([]byte(nil), body...)
	copy(linked[4:], le32(tImage+0x200))
	img, target := targetImage(t, linked, nil)
	syms := resolver()
	syms.explicit[gName] = tImage + 0x200
	v, err := compare(obj, inlineFunction(), img, target, 0, syms)
	if err != nil || !v.Same || v.Masked != 0 {
		t.Fatalf("the pointer names g where the map places it: %+v, %v", v, err)
	}
	for name, address := range map[string]uint32{"no address": 0, "another address": tImage + 0x240} {
		syms = resolver()
		if address != 0 {
			syms.explicit[gName] = address
		}
		v, err = compare(obj, inlineFunction(), img, target, 0, syms)
		if err != nil || v.Same {
			t.Fatalf("%s: %+v, %v", name, v, err)
		}
	}
}

const xtName = "@$xt$3Tab"

// tableObject is an object whose function loads the address of a table in its _DATA (mov eax, table; ret); the table's first
// word points to the type descriptor xtName, which the object defines as a communal segment, as Borland does for an exception
// table.
func tableObject(desc []byte) *object.Object {
	code := []byte{0xb8, 0, 0, 0, 0, 0xc3}
	codeMask := []bool{false, true, true, true, true, false}
	data := []byte{0, 0, 0, 0, 0x11, 0x22, 0x33, 0x44}
	dataMask := []bool{true, true, true, true, false, false, false, false}
	return &object.Object{Format: "omf", Segments: []*object.Segment{
		{Name: "_TEXT", Class: "CODE", Code: true, Length: uint32(len(code)), Data: code, Mask: codeMask,
			Fixups: []object.Fixup{{Offset: 1, Width: 4, TargetSegment: 2}}},
		{Name: "_DATA", Class: "DATA", Length: uint32(len(data)), Data: data, Mask: dataMask,
			Fixups: []object.Fixup{{Offset: 0, Width: 4, Symbol: xtName}}},
		communalSeg(xtName, desc),
	}, Publics: []object.Public{{Name: "@f$qv", Segment: 0, Offset: 0}}}
}

// tableTarget places the function at 0x401000, the descriptor at tDtorAt and the table at 0x402000.
func tableTarget(t *testing.T, desc []byte) (*pe.Image, []byte) {
	t.Helper()
	fn := []byte{0xb8, 0x00, 0x20, 0x40, 0x00, 0xc3}
	text := make([]byte, 0x200)
	copy(text, fn)
	copy(text[tDtorAt-tImage:], desc)
	data := []byte{0x00, 0x11, 0x40, 0x00, 0x11, 0x22, 0x33, 0x44}
	img, err := pe.Parse(x86fixture.PEWithData(0x400000, text, data))
	if err != nil {
		t.Fatal(err)
	}
	return img, fn
}

func TestATypeDescriptorReachedThroughADataTableIsComparedToo(t *testing.T) {
	syms := symbolResolver{explicit: map[string]uint32{xtName: tDtorAt}}
	fn := Function{Name: "f", Source: "f.cpp", Address: tImage, Size: 6, Flags: "-3"}
	img, target := tableTarget(t, dtorBytes)
	v, err := compare(tableObject(dtorBytes), fn, img, target, 0, syms)
	if err != nil || !v.Same || !strings.Contains(v.Reason, "1 inline function") {
		t.Fatalf("an equal descriptor behind a table: %+v, %v", v, err)
	}
	other := append([]byte(nil), dtorBytes...)
	other[5] ^= 0x20
	img, target = tableTarget(t, other)
	v, err = compare(tableObject(dtorBytes), fn, img, target, 0, syms)
	if err != nil || v.Same || !strings.Contains(v.Reason, xtName) || !strings.Contains(v.Reason, "byte 5") {
		t.Fatalf("a descriptor that differs behind a table must not pass: %+v, %v", v, err)
	}
}

func TestMaskedInlineBytesNameTheSymbolTheMapLacks(t *testing.T) {
	body := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
	unknown := object.Fixup{Offset: 4, Width: 4, Relative: true, Symbol: "__DestructorCountPtr"}
	img, target := targetImage(t, callerOf(tDtorAt, 0x401000), nil)
	v, err := compare(inlineObject(communalSeg(dtorName, body, unknown)), inlineFunction(), img, target, 0, resolver())
	if err != nil || v.Same || !strings.Contains(v.Reason, "__DestructorCountPtr") || !strings.Contains(v.Reason, dtorName) {
		t.Fatalf("the reason must say which symbol in which inline function is missing from the map: %+v, %v", v, err)
	}
}

func TestALongChainOfInlineFunctionsIsFollowedToItsEnd(t *testing.T) {
	// f calls link0, which calls link1, ... link5: six levels, each 10 bytes at 0x401100 + 0x10*i.
	const links = 6
	name := func(i int) string { return "@L" + string(rune('0'+i)) + "@$bdtr$qv" }
	at := func(i int) uint32 { return tDtorAt + uint32(0x10*i) }
	syms := symbolResolver{explicit: map[string]uint32{}}
	var segs []*object.Segment
	data := make([]byte, 0x300)
	copy(data, callerOf(tImage, at(0)))
	for i := 0; i < links; i++ {
		syms.explicit[name(i)] = at(i)
		body := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3}
		var fixups []object.Fixup
		var target []byte
		if i+1 < links {
			fixups = []object.Fixup{{Offset: 4, Width: 4, Relative: true, Symbol: name(i + 1)}}
			target = callerOf(at(i), at(i+1))
		} else {
			body = []byte{0x55, 0x8b, 0xec, 0x90, 0x90, 0x90, 0x90, 0x90, 0x5d, 0xc3}
			target = append([]byte(nil), body...)
		}
		copy(data[at(i)-tImage:], target)
		segs = append(segs, communalSeg(name(i), body, fixups...))
	}
	obj := inlineObject(segs...)
	obj.Segments[0].Fixups[0].Symbol = name(0)
	check := func() Verdict {
		img, err := pe.Parse(x86fixture.PE(0x400000, data))
		if err != nil {
			t.Fatal(err)
		}
		v, err := compare(obj, inlineFunction(), img, data[:10], 0, syms)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	if v := check(); !v.Same || !strings.Contains(v.Reason, "6 inline functions") {
		t.Fatalf("the whole chain must be compared: %+v", v)
	}
	data[at(links-1)-tImage+5] = 0xcc
	if v := check(); v.Same || !strings.Contains(v.Reason, name(links-1)) {
		t.Fatalf("a difference at the end of a long chain must be found: %+v", v)
	}
}

func TestAnInlineFunctionBiggerThanTheCapIsRefusedNotTruncated(t *testing.T) {
	big := make([]byte, maxCommunalBytes+1)
	img, target := targetImage(t, dtorBytes, nil)
	v, err := compare(inlineObject(communalSeg(dtorName, big)), inlineFunction(), img, target, 0, resolver())
	if err != nil || v.Same || !strings.Contains(v.Reason, "too large") {
		t.Fatalf("a cap that silently cut the comparison short would be a hole: %+v, %v", v, err)
	}
}
