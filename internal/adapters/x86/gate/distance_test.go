package gate

import "testing"

// code assembles bytes for readability in the tests below.
func code(b ...byte) []byte { return b }

// testImage says which values are addresses of the module in these tests: the range of a small image at the usual base.
func testImage(va uint32) bool { return va >= 0x00400000 && va < 0x004b0000 }

func TestAnIdenticalFunctionIsAtDistanceZero(t *testing.T) {
	b := code(0x55, 0x8b, 0xec, 0x8b, 0x45, 0xfc, 0x5d, 0xc3) // push ebp; mov ebp,esp; mov eax,[ebp-4]; pop ebp; ret
	if d := Measure(b, nil, b, testImage); d != (Distance{}) {
		t.Fatalf("distance of a function from itself = %+v, want all zero", d)
	}
}

func TestARegisterOnlyDifferenceInAnEvaluationRegisterIsOneEvalRow(t *testing.T) {
	cand := code(0x8b, 0x45, 0xfc, 0xc3) // mov eax,[ebp-4]
	targ := code(0x8b, 0x55, 0xfc, 0xc3) // mov edx,[ebp-4]
	d := Measure(cand, nil, targ, testImage)
	want := Distance{RegsEval: 1, Bytes: 1, AlignedBytes: 1}
	if d != want {
		t.Fatalf("distance = %+v, want %+v", d, want)
	}
}

func TestARegisterOnlyDifferenceInACalleeSavedRegisterIsOneLocalRow(t *testing.T) {
	cand := code(0x8b, 0xd8, 0xc3) // mov ebx,eax
	targ := code(0x8b, 0xf0, 0xc3) // mov esi,eax
	d := Measure(cand, nil, targ, testImage)
	want := Distance{RegsLocal: 1, Bytes: 1, AlignedBytes: 1}
	if d != want {
		t.Fatalf("distance = %+v, want %+v", d, want)
	}
}

func TestADifferentLocalSlotIsASlotDifferenceNotAnOrderDifference(t *testing.T) {
	cand := code(0x8b, 0x45, 0xfc, 0xc3) // mov eax,[ebp-4]
	targ := code(0x8b, 0x45, 0xf8, 0xc3) // mov eax,[ebp-8]
	d := Measure(cand, nil, targ, testImage)
	want := Distance{Slots: 2, Bytes: 1, AlignedBytes: 1}
	if d != want {
		t.Fatalf("distance = %+v, want %+v", d, want)
	}
}

func TestADifferentParameterIsAnOrderDifferenceAsWellAsASlotDifference(t *testing.T) {
	cand := code(0x8b, 0x45, 0x08, 0xc3) // mov eax,[ebp+8]
	targ := code(0x8b, 0x45, 0x0c, 0xc3) // mov eax,[ebp+12]
	d := Measure(cand, nil, targ, testImage)
	if d.Order != 2 || d.Slots != 2 {
		t.Fatalf("distance = %+v, want order 2 and slots 2: a parameter is not a masked local", d)
	}
}

func TestAnExtraInstructionIsOneOrderStepAndOneByteOfSize(t *testing.T) {
	cand := code(0x51, 0x8b, 0x45, 0xfc, 0xc3) // push ecx; mov eax,[ebp-4]; ret
	targ := code(0x8b, 0x45, 0xfc, 0xc3)
	d := Measure(cand, nil, targ, testImage)
	if d.Order != 1 || d.Size != 1 || d.Slots != 0 || d.RegsEval != 0 || d.RegsLocal != 0 {
		t.Fatalf("distance = %+v, want order 1 and size 1 only", d)
	}
}

func TestASizeMismatchStillGetsAnOrderDistance(t *testing.T) {
	cand := code(0x90, 0xc3) // nop; ret
	targ := code(0xc3)
	d := Measure(cand, nil, targ, testImage)
	if d.Order != 1 || d.Size != 1 {
		t.Fatalf("distance = %+v, want order 1 and size 1 for a function one nop long", d)
	}
}

func TestAnAddressInTheImageIsMaskedSoADifferentSymbolIsNotAnOrderDifference(t *testing.T) {
	cand := code(0xa1, 0x84, 0x68, 0x49, 0x00, 0xc3) // mov eax,[0x00496884]
	targ := code(0xa1, 0x90, 0x68, 0x49, 0x00, 0xc3) // mov eax,[0x00496890]
	mask := []bool{false, true, true, true, true, false}
	d := Measure(cand, mask, targ, testImage)
	if d != (Distance{}) {
		t.Fatalf("distance = %+v, want zero: the bytes of a fixup are not counted and the address is a symbol token", d)
	}
}

func TestAFixupMasksOnlyTheOperandItCovers(t *testing.T) {
	// mov dword ptr [esi+4], <address>: the fixup covers the immediate, not the displacement.
	cand := code(0xc7, 0x46, 0x04, 0x00, 0x00, 0x00, 0x00, 0xc3)
	mask := []bool{false, false, false, true, true, true, true, false}
	same := code(0xc7, 0x46, 0x04, 0x34, 0x12, 0x4a, 0x00, 0xc3)
	if d := Measure(cand, mask, same, testImage); d != (Distance{}) {
		t.Fatalf("distance = %+v, want zero: the displacement is the same and the address is masked", d)
	}
	other := code(0xc7, 0x46, 0x08, 0x34, 0x12, 0x4a, 0x00, 0xc3)
	if d := Measure(cand, mask, other, testImage); d.Order != 2 {
		t.Fatalf("distance = %+v, want order 2: a different displacement must still count", d)
	}
}

func TestAFixupOnTheDisplacementDoesNotMaskAnImmediateThatAlsoHoldsZero(t *testing.T) {
	// cmp dword ptr [address], 0: the placeholder in the candidate is 0 and so is the immediate.
	cand := code(0x83, 0x3d, 0x00, 0x00, 0x00, 0x00, 0x00, 0xc3)
	mask := []bool{false, false, true, true, true, true, false, false}
	same := code(0x83, 0x3d, 0x88, 0x14, 0x49, 0x00, 0x00, 0xc3)
	if d := Measure(cand, mask, same, testImage); d != (Distance{}) {
		t.Fatalf("distance = %+v, want zero", d)
	}
	other := code(0x83, 0x3d, 0x88, 0x14, 0x49, 0x00, 0x01, 0xc3)
	if d := Measure(cand, mask, other, testImage); d.Order != 2 {
		t.Fatalf("distance = %+v, want order 2: a different immediate must still count", d)
	}
}

func TestACallTargetIsMaskedByTheRelativeRule(t *testing.T) {
	cand := code(0xe8, 0x10, 0x00, 0x00, 0x00, 0xc3) // call +0x10
	targ := code(0xe8, 0x20, 0x00, 0x00, 0x00, 0xc3) // call +0x20
	mask := []bool{false, true, true, true, true, false}
	if d := Measure(cand, mask, targ, testImage); d.Order != 0 {
		t.Fatalf("distance = %+v, want order 0 for a call to another address", d)
	}
}

func TestBytesThatCannotBeDecodedAreNotAPanicAndStillCountAsByteDifferences(t *testing.T) {
	cand := code(0x0f, 0xff, 0xff, 0xc3)
	targ := code(0x0f, 0xff, 0xfe, 0xc3)
	d := Measure(cand, nil, targ, testImage)
	if d.Bytes != 1 {
		t.Fatalf("distance = %+v, want one differing byte", d)
	}
}

func TestPackedRanksOrderBeforeSizeBeforeSlotsBeforeRegisters(t *testing.T) {
	ordered := []Distance{
		{},
		{Bytes: 1},
		{RegsEval: 1},
		{RegsLocal: 1},
		{Slots: 1},
		{Size: 1},
		{Order: 1},
	}
	for i := 1; i < len(ordered); i++ {
		if ordered[i-1].Packed() >= ordered[i].Packed() {
			t.Errorf("Packed(%+v) = %d is not below Packed(%+v) = %d", ordered[i-1], ordered[i-1].Packed(), ordered[i], ordered[i].Packed())
		}
	}
	if (Distance{}).Packed() != 0 {
		t.Error("a zero distance must pack to 0, the score of a match")
	}
	if got := (Distance{Order: 5000, Bytes: 9999}).Packed(); got != (Distance{Order: 1023, Bytes: 1023}).Packed() {
		t.Errorf("a component above 1023 must be capped, got %d", got)
	}
}

func TestTheDistanceLineRoundTripsThroughParse(t *testing.T) {
	d := Distance{Order: 3, Size: 1, Slots: 4, RegsLocal: 2, RegsEval: 5, Bytes: 17}
	line := d.String()
	got, ok := ParseDistance("DISTANCE " + line)
	if !ok || got != d {
		t.Fatalf("round trip of %q gave %+v, ok %v", line, got, ok)
	}
	for _, bad := range []string{"", "DIFFERENT byte 3", "DISTANCE order=x", "DISTANCE order=1 size=2", "SAME 4 bytes"} {
		if _, ok := ParseDistance(bad); ok {
			t.Errorf("ParseDistance(%q) accepted a line it should refuse", bad)
		}
	}
}

// Without a frame pointer one local more moves every offset from esp. That is a matter of slots, not of wrong
// instructions: else a draft that is right but for one local ranks behind one with other code.
func TestAShiftedStackOffsetIsASlotDifferenceNotAnOrderDifference(t *testing.T) {
	for name, pair := range map[string][2][]byte{
		"a larger frame": {
			{0x83, 0xec, 0x0c, 0x8b, 0x44, 0x24, 0x10, 0x89, 0x44, 0x24, 0x08, 0xc3},
			{0x83, 0xec, 0x08, 0x8b, 0x44, 0x24, 0x0c, 0x89, 0x44, 0x24, 0x04, 0xc3},
		},
		"an indexed operand": {
			{0x8b, 0x44, 0x24, 0x08, 0x89, 0x4c, 0x8c, 0x10, 0xc3},
			{0x8b, 0x44, 0x24, 0x04, 0x89, 0x4c, 0x8c, 0x0c, 0xc3},
		},
	} {
		if d := Measure(pair[0], nil, pair[1], nil); d.Order != 0 || d.Slots == 0 {
			t.Errorf("%s: %s", name, d)
		}
	}
}

func TestAConstantOutsideTheImageIsNotMaskedAsAnAddress(t *testing.T) {
	// and eax, 0x00ffffff against and eax, 0x00ff00ff: both lie between 0x400000 and 0x1000000 but outside this image.
	cand := code(0x25, 0xff, 0xff, 0xff, 0x00, 0xc3)
	targ := code(0x25, 0xff, 0x00, 0xff, 0x00, 0xc3)
	if d := Measure(cand, nil, targ, testImage); d.Order != 2 {
		t.Fatalf("distance = %+v, want order 2: a mask constant is not an address", d)
	}
	cand2 := code(0x25, 0x84, 0x68, 0x49, 0x00, 0xc3)
	targ2 := code(0x25, 0x90, 0x68, 0x49, 0x00, 0xc3)
	if d := Measure(cand2, nil, targ2, testImage); d.Order != 0 {
		t.Fatalf("distance = %+v, want order 0: both values are addresses inside the image", d)
	}
	if d := Measure(cand2, nil, targ2, nil); d.Order != 2 {
		t.Fatalf("distance = %+v, want order 2 when no image is known, so nothing is guessed to be an address", d)
	}
}
