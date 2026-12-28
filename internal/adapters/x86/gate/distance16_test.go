package gate

import (
	"testing"

	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/object"
	fx "reddington/internal/adapters/x86/x86fixture"
)

func TestSixteenBitDistanceOfEqualCodeIsZero(t *testing.T) {
	code := []byte{0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x26, 0xa3, 0x34, 0x12, 0xc9, 0xcb}
	if d := Measure16(code, nil, code, nil); d != (Distance{}) {
		t.Errorf("distance %v", d)
	}
}

func TestSixteenBitDistanceMasksAddressesAndKeepsMemberOffsets(t *testing.T) {
	// mov ax, [1234h] against mov ax, [5678h]: the same instruction, two bytes apart.
	d := Measure16([]byte{0xa1, 0x34, 0x12}, nil, []byte{0xa1, 0x78, 0x56}, nil)
	if d.Order != 0 || d.Bytes != 2 {
		t.Errorf("addresses: %v", d)
	}
	// mov ax, [bx+4] against mov ax, [bx+6]: another member.
	if d = Measure16([]byte{0x8b, 0x47, 0x04}, nil, []byte{0x8b, 0x47, 0x06}, nil); d.Order != 2 {
		t.Errorf("member offsets: %v", d)
	}
}

func TestSixteenBitDistanceTellsAMemberOffsetFromAnAddressAtTheByteLimits(t *testing.T) {
	cases := []struct {
		name      string
		cand, tgt []byte
		order     int
	}{
		{"127 is a member offset", []byte{0x8b, 0x47, 0x7f}, []byte{0x8b, 0x47, 0x7e}, 2},
		{"128 is an address", []byte{0x8b, 0x87, 0x80, 0x00}, []byte{0x8b, 0x87, 0x81, 0x00}, 0},
		{"-128 is a member offset", []byte{0x8b, 0x47, 0x80}, []byte{0x8b, 0x47, 0x81}, 2},
		{"-129 is an address", []byte{0x8b, 0x87, 0x7f, 0xff}, []byte{0x8b, 0x87, 0x7e, 0xff}, 0},
	}
	for _, c := range cases {
		if d := Measure16(c.cand, nil, c.tgt, nil); d.Order != c.order {
			t.Errorf("%s: %v", c.name, d)
		}
	}
	// The limits themselves: the last kept offset against the first masked one.
	if d := Measure16([]byte{0x8b, 0x47, 0x7f}, nil, []byte{0x8b, 0x87, 0x80, 0x00}, nil); d.Order != 2 {
		t.Errorf("127 against 128: %v", d)
	}
	if d := Measure16([]byte{0x8b, 0x47, 0x80}, nil, []byte{0x8b, 0x87, 0x7f, 0xff}, nil); d.Order != 2 {
		t.Errorf("-128 against -129: %v", d)
	}
	// A direct operand is an address however small it is.
	if d := Measure16([]byte{0xa1, 0x10, 0x00}, nil, []byte{0xa1, 0x12, 0x00}, nil); d.Order != 0 {
		t.Errorf("a direct operand under 128: %v", d)
	}
}

func TestSixteenBitDistanceReadsBPAsAFrameSlot(t *testing.T) {
	// mov ax,[bp-2] against mov ax,[bp-4]: the same shape, a local in another place.
	d := Measure16([]byte{0x8b, 0x46, 0xfe}, nil, []byte{0x8b, 0x46, 0xfc}, nil)
	if d.Order != 0 || d.Slots != 2 {
		t.Errorf("locals: %v", d)
	}
	// mov ax,[bp+6] against mov ax,[bp+8]: a parameter keeps its offset in the token.
	if d = Measure16([]byte{0x8b, 0x46, 0x06}, nil, []byte{0x8b, 0x46, 0x08}, nil); d.Order != 2 || d.Slots != 2 {
		t.Errorf("parameters: %v", d)
	}
}

func TestSixteenBitDistanceCountsASegmentOverride(t *testing.T) {
	if d := Measure16([]byte{0xa1, 0x10, 0x00}, nil, []byte{0x26, 0xa1, 0x10, 0x00}, nil); d.Order != 2 {
		t.Errorf("distance %v", d)
	}
}

func TestSixteenBitDistanceSkipsABytePairTheLoaderWrites(t *testing.T) {
	// mov ax,imm16: the object has a fixup there and holds 0, the program the selector the loader wrote.
	cand, target := []byte{0xb8, 0x00, 0x00, 0xcb}, []byte{0xb8, 0x34, 0x12, 0xcb}
	covered := []bool{false, true, true, false}
	if d := Measure16(cand, covered, target, covered); d.Order != 0 {
		t.Errorf("relocated: %v", d)
	}
	if d := Measure16(cand, covered, target, nil); d.Order != 2 {
		t.Errorf("not relocated: %v", d)
	}
}

// distanceOf measures a function of segment 1 at offset 0x10 of a 16-bit program against its bytes there.
func distanceOf(t *testing.T, target []byte, relocs []fx.NEReloc, f object.Function, syms map[string]uint32,
	size int) Distance {
	t.Helper()
	return distanceCompare(t, target, relocs, syms).distance(f, target, size)
}

// distanceCompare is a compare16 of a three-segment program whose first segment holds target at offset 0x10.
func distanceCompare(t *testing.T, target []byte, relocs []fx.NEReloc, syms map[string]uint32) *compare16 {
	t.Helper()
	seg1 := make([]byte, 0x80)
	copy(seg1[0x10:], target)
	img, err := ne.Parse(fx.NE([]fx.NESegment{{Code: true, Data: seg1, Relocs: relocs}, {Data: make([]byte, 0x10)},
		{Code: true, Data: make([]byte, 0x80)}}, nil, nil, nil))
	if err != nil {
		t.Fatal(err)
	}
	return &compare16{img: img, seg: 1, off: 0x10, syms: syms}
}

func TestSixteenBitDistanceReadsAFarCallTheLinkerMadeNearAsTheCallItIs(t *testing.T) {
	// The object holds call far _callee (9a, a 16:16 pointer fixup); the program holds nop; push cs; call near.
	target := []byte{0x90, 0x0e, 0xe8, 0x2b, 0x00, 0xcb}
	object16 := func(kind object.FixupKind, op byte, at int) object.Function {
		return object.Function{Bytes: []byte{op, 0, 0, 0, 0, 0xcb}, Mask: make([]bool, 6),
			Fixups: []object.Fixup{{Offset: uint32(at), Width: 4, Kind: kind, Symbol: "_callee"}}}
	}
	same := map[string]uint32{"_callee": 1<<16 | 0x40}
	if d := distanceOf(t, target, nil, object16(object.FixupPointer, 0x9a, 1), same, len(target)); d != (Distance{}) {
		t.Errorf("a call within the segment: %v", d)
	}
	other := map[string]uint32{"_callee": 3<<16 | 0x40}
	if d := distanceOf(t, target, nil, object16(object.FixupPointer, 0x9a, 1), other, len(target)); d == (Distance{}) {
		t.Error("a call into another segment was rewritten")
	}
	if d := distanceOf(t, target, nil, object16(object.FixupOffset, 0x9a, 1), same, len(target)); d == (Distance{}) {
		t.Error("an offset fixup was rewritten as a far call")
	}
	if d := distanceOf(t, target, nil, object16(object.FixupPointer, 0xea, 1), same, len(target)); d == (Distance{}) {
		t.Error("a far jump was rewritten as a call")
	}
	if d := distanceOf(t, target, nil, object16(object.FixupPointer, 0x9a, 0), same, len(target)); d == (Distance{}) {
		t.Error("a pointer at the first byte was rewritten")
	}
	short := object.Function{Bytes: []byte{0x9a, 0, 0, 0}, Mask: make([]bool, 4),
		Fixups: []object.Fixup{{Offset: 1, Width: 4, Kind: object.FixupPointer, Symbol: "_callee"}}}
	unrewritten := Measure16(short.Bytes, []bool{false, true, true, true}, target, make([]bool, len(target)))
	if d := distanceOf(t, target, nil, short, same, len(target)); d != unrewritten {
		t.Errorf("a pointer that runs past the code was rewritten: %v, want %v", d, unrewritten)
	}
	// The rewritten bytes are compared with the program's, not skipped as fixup bytes: a program that holds another
	// byte where push cs should be differs there.
	changed := []byte{0x90, 0x0f, 0xe8, 0x2b, 0x00, 0xcb}
	if d := distanceOf(t, changed, nil, object16(object.FixupPointer, 0x9a, 1), same, len(changed)); d.Bytes != 1 {
		t.Errorf("bytes at the rewritten call: %v", d)
	}
}

func TestSixteenBitDistanceMasksWhatTheLoaderRelocatesInTheProgram(t *testing.T) {
	// mov ax,imm16 with a fixup in the object: the loader relocates the program's, two bytes at offset 0x11.
	target := []byte{0xb8, 0x34, 0x12, 0xcb}
	f := object.Function{Bytes: []byte{0xb8, 0, 0, 0xcb}, Mask: make([]bool, 4),
		Fixups: []object.Fixup{{Offset: 1, Width: 2, Kind: object.FixupSegment, Symbol: "_far"}}}
	relocs := []fx.NEReloc{{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0x11}, Target1: 3}}
	if d := distanceOf(t, target, relocs, f, nil, len(target)); d.Order != 0 {
		t.Errorf("relocated: %v", d)
	}
	if d := distanceOf(t, target, nil, f, nil, len(target)); d.Order != 2 {
		t.Errorf("not relocated: %v", d)
	}
}

func TestSixteenBitDistanceDoesNotCountPaddingAfterTheFunction(t *testing.T) {
	target := []byte{0x55, 0xcb}
	f := object.Function{Bytes: []byte{0x55, 0xcb, 0x90, 0x90}, Mask: make([]bool, 4)}
	if d := distanceOf(t, target, nil, f, nil, len(target)); d != (Distance{}) {
		t.Errorf("trailing nops: %v", d)
	}
	f = object.Function{Bytes: []byte{0x55, 0xcb, 0x90, 0xc3}, Mask: make([]bool, 4)}
	if d := distanceOf(t, target, nil, f, nil, len(target)); d.Size != 2 {
		t.Errorf("trailing code: %v", d)
	}
}

func TestSixteenBitDifferentVerdictCarriesADistance(t *testing.T) {
	cfg := workspace16(t, program16(true))
	m := module16()
	m.Code = append([]byte{0x90}, m.Code...)
	cfg.Function.Size++
	if v, _ := check16Verdict(t, cfg, module16()); v.Same || v.Distance == nil {
		t.Errorf("verdict %+v", v)
	}
}

func TestSixteenBitSameVerdictCarriesNoDistance(t *testing.T) {
	if v, _ := check16Verdict(t, workspace16(t, program16(true)), module16()); !v.Same || v.Distance != nil {
		t.Errorf("verdict %+v", v)
	}
}
