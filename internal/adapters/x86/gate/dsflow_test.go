package gate

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/ne"
	fx "reddington/internal/adapters/x86/x86fixture"
)

// dsCode builds the function of a DS-flow test: the program's bytes, the loader relocations of its immediates and the
// references the compiled object makes.
type dsCode struct {
	code   []byte
	refs   []fx.Ref16
	relocs []fx.NEReloc
	// modules are the program's imported modules, for a relocation that names one.
	modules []string
}

func (d *dsCode) raw(b ...byte) *dsCode {
	d.code = append(d.code, b...)
	return d
}

// selector emits mov ax, SEG sym (b8 ?? ??): the loader writes the selector of segment target, and the object refers
// to the segment of sym.
func (d *dsCode) selector(target uint16, sym string) *dsCode {
	d.reloc(fx.NESourceSegment, fx.NETargetInternal, target, len(d.code)+1)
	d.refs = append(d.refs, fx.Ref16{Offset: len(d.code) + 1, Loc: fx.OMFSegment, Symbol: sym})
	return d.raw(0xb8, 0, 0)
}

func (d *dsCode) reloc(source, flags byte, target uint16, at int) {
	d.relocs = append(d.relocs, fx.NEReloc{Source: source, Flags: flags, Sites: []uint16{uint16(0x10 + at)}, Target1: target}) //nolint:gosec // small fixture offsets
}

// loadDS emits mov ax, SEG sym; mov ds, ax.
func (d *dsCode) loadDS(target uint16, sym string) *dsCode {
	return d.selector(target, sym).raw(0x8e, 0xd8)
}

// far emits dec word [_far], a DS-relative operand on a public of segment 3.
func (d *dsCode) far() *dsCode {
	d.refs = append(d.refs, fx.Ref16{Offset: len(d.code) + 2, Loc: fx.OMFOffset16, Symbol: "_far"})
	return d.raw(0xff, 0x0e, 0x10, 0x00)
}

// near emits mov ax, [_near], a DS-relative operand on a public of DGROUP.
func (d *dsCode) near() *dsCode {
	d.refs = append(d.refs, fx.Ref16{Offset: len(d.code) + 1, Loc: fx.OMFOffset16, Symbol: "_near"})
	return d.raw(0xa1, 0x34, 0x01)
}

// dgroupSelector emits mov ds, [the CONST word that holds the selector of segment 3].
func (d *dsCode) dgroupSelector() *dsCode {
	d.refs = append(d.refs, fx.Ref16{Offset: len(d.code) + 2, Loc: fx.OMFOffset16, Segment: "CONST"})
	return d.raw(0x8e, 0x1e, 0xe2, 0x00)
}

// run gates the function and returns the verdict. The program is the three-segment one of gate16_test.go: code, DGROUP
// (segment 2, whose word at 0xe2 holds the selector of segment 3) and a far data segment (3).
func (d *dsCode) run(t *testing.T) Verdict {
	t.Helper()
	code := append(append([]byte(nil), d.code...), 0xcb)
	seg1 := make([]byte, 0x80)
	copy(seg1[0x10:], code)
	program := fx.NE([]fx.NESegment{
		{Code: true, Data: seg1, Relocs: d.relocs},
		{Data: make([]byte, 0x200), Relocs: []fx.NEReloc{
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0xe2}, Target1: 3},
		}},
		{Data: make([]byte, 0x20)},
	}, nil, d.modules, nil)
	obj := append([]byte(nil), code...)
	for _, r := range d.refs {
		obj[r.Offset], obj[r.Offset+1] = 0, 0
	}
	cfg := workspace16(t, program)
	cfg.Function.Size = len(code)
	stub := &stubRunner{object: fx.OMF16(fx.Module16{Name: "F", Code: obj, Refs: d.refs, Const: []byte{0, 0},
		ConstRefs: []fx.Ref16{{Offset: 0, Loc: fx.OMFSegment, Symbol: "_far"}}, BSS: 2})}
	v, err := Check(context.Background(), cfg, stub)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func wantSame(t *testing.T, v Verdict) {
	t.Helper()
	if !v.Same {
		t.Fatalf("verdict %+v, want SAME", v)
	}
}

func wantDifferent(t *testing.T, v Verdict, reason string) {
	t.Helper()
	if v.Same || !strings.Contains(v.Reason, reason) {
		t.Fatalf("verdict %+v, want DIFFERENT with %q", v, reason)
	}
}

var (
	pushSSPopDS = []byte{0x16, 0x1f}
	pushDS      = []byte{0x1e}
	popDS       = []byte{0x1f}
)

func TestSixteenBitADSLoadedWithAnotherSegmentReachesItsPublics(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").far().raw(pushSSPopDS...).near()
	wantSame(t, d.run(t))
}

func TestSixteenBitAWrongSegmentInDSIsDifferent(t *testing.T) {
	// DS is loaded with DGROUP through a selector, so a public of segment 3 is out of reach.
	d := (&dsCode{}).loadDS(2, "_near").far()
	wantDifferent(t, d.run(t), "which holds DGROUP")
}

func TestSixteenBitADSTwoPathsDisagreeOnIsDifferent(t *testing.T) {
	// or ax,ax; je +2; push ss; pop ds: one path reaches the access with DGROUP in DS, the other with segment 3.
	d := (&dsCode{}).loadDS(3, "_far").raw(0x0b, 0xc0, 0x74, 0x02).raw(pushSSPopDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAPushedDSIsRestoredByPopDS(t *testing.T) {
	// push ds; mov ds,ax; pop ds: a block copy borrows DS, and segment 3 is back afterwards.
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x8e, 0xd8).raw(popDS...).far()
	wantSame(t, d.run(t))
}

func TestSixteenBitAPopDSTakesTheWordOnTopOfTheStack(t *testing.T) {
	// push ds; push es; pop ds: DS now holds ES, which the walk does not know, not the pushed segment 3.
	d := (&dsCode{}).loadDS(3, "_far").raw(0x1e, 0x06, 0x1f).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAPopDSWithNothingPushedByTheFunctionIsUnknown(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAPopDSThatIsAJumpTargetIsNotTheOneAfterPushSS(t *testing.T) {
	// test bx,bx; je L; push ss; L: pop ds. The byte before pop ds is a push ss (0x16), but one path skips it and
	// pops the word the function pushed earlier; the stacks of the two paths differ in depth.
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x85, 0xdb, 0x74, 0x01, 0x16).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitTwoPathsThatPushDifferentSegmentsDisagreeOnThePoppedOne(t *testing.T) {
	// test bx,bx; je L; push ds; jmp M; L: push ss; M: pop ds
	d := (&dsCode{}).loadDS(3, "_far").raw(0x85, 0xdb, 0x74, 0x03, 0x1e, 0xeb, 0x01, 0x16).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAPushOfAThirtyTwoBitRegisterIsTwoWords(t *testing.T) {
	// push ds; push eax; pop ax; pop ds: pop ax takes the low half of eax, so pop ds takes its high half.
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x66, 0x50, 0x58).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAWriteToSPThatIsNotAddOrSubLosesTheStack(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x83, 0xcc, 0x02).raw(popDS...).far() // or sp,2
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAFrameTooLargeToFollowLosesTheStack(t *testing.T) {
	// push ds; sub sp,4000h; add sp,4000h; pop ds
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x81, 0xec, 0x00, 0x40, 0x81, 0xc4, 0x00, 0x40).
		raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitLeaveAndEnterLoseTheStack(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0xc9).raw(popDS...).far() // leave
	wantDifferent(t, d.run(t), "cannot follow")
}

// A call, an enter or a write to SP leaves the words below it unknown, but a word pushed afterwards is on top and comes
// back to its pop.
func TestSixteenBitAPushAfterTheDepthWasLostIsStillRestored(t *testing.T) {
	for name, loss := range map[string][]byte{
		"call":    {0xe8, 0x00, 0x00},
		"enter":   {0xc8, 0x08, 0x00, 0x00},
		"or sp,2": {0x83, 0xcc, 0x02},
	} {
		// push ds; mov ds,bx; pop ds
		d := (&dsCode{}).loadDS(3, "_far").raw(loss...).raw(pushDS...).raw(0x8e, 0xdb).raw(popDS...).far()
		t.Run(name, func(t *testing.T) { wantSame(t, d.run(t)) })
	}
}

// A loop reaches its push ss ... pop ds first with words below it and then, after a call, without them. The word on top
// is the same on both paths.
func TestSixteenBitPathsOfDifferentDepthAgreeOnTheTopWord(t *testing.T) {
	// push ax; L: push ss; pop ds; mov ax,[_near]; call; test bx,bx; jne L
	d := (&dsCode{}).raw(0x50).raw(pushSSPopDS...)
	wantSame(t, d.near().raw(0xe8, 0x00, 0x00, 0x85, 0xdb, 0x75, 0xf4).run(t))
}

// The deeper path reaches the join first. Its top word differs from the other's, though its bottom word is the same.
func TestSixteenBitADeeperPathWithAnotherTopWordIsUnknown(t *testing.T) {
	// push ds; test bx,bx; je A; jmp L; A: push ss; L: pop ds
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x85, 0xdb, 0x74, 0x02, 0xeb, 0x01, 0x16).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitACallBetweenPushDSAndPopDSIsUnknown(t *testing.T) {
	// The callee may have popped the word as an argument.
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0xe8, 0x00, 0x00).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAPopPastWhatWasPushedSinceTheLossIsUnknown(t *testing.T) {
	// push ds; call; push es; pop ax; pop ds: the second pop reaches below the call.
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0xe8, 0x00, 0x00, 0x06, 0x58).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAPopIntoSPLosesTheStack(t *testing.T) {
	// push ds; push ax; pop sp; pop ds
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x50, 0x5c).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAnExchangeWithSPLosesTheStack(t *testing.T) {
	// xchg with SP written first (94; 87 c4) and second (87 e0), between push ds and pop ds.
	for _, xchg := range [][]byte{{0x94}, {0x87, 0xc4}, {0x87, 0xe0}} {
		d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(xchg...).raw(popDS...).far()
		wantDifferent(t, d.run(t), "cannot follow")
		// The other register holds the old SP: mov ds,ax after it.
		d = (&dsCode{}).selector(3, "_far").raw(xchg...).raw(0x8e, 0xd8).far()
		wantDifferent(t, d.run(t), "cannot follow")
	}
}

func TestSixteenBitPopaForgetsTheGeneralRegisters(t *testing.T) {
	d := (&dsCode{}).selector(3, "_far").raw(0x60, 0x61, 0x8e, 0xd8).far() // pusha; popa; mov ds,ax
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAnInterruptMayChangeAX(t *testing.T) {
	d := (&dsCode{}).selector(3, "_far").raw(0xcd, 0x21, 0x8e, 0xd8).far() // int 21h; mov ds,ax
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitLESLeavesDSAlone(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(0xc4, 0x3f).far() // les di,[bx]
	wantSame(t, d.run(t))
}

func TestSixteenBitXCHGMovesTheSelectorOutOfAX(t *testing.T) {
	d := (&dsCode{}).selector(3, "_far").raw(0x93, 0x8e, 0xd8).far() // xchg ax,bx; mov ds,ax
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitInstructionsThatOnlyWriteTheirFirstOperandKeepTheSelector(t *testing.T) {
	// mov ax,SEG; add bx,1; cmp bx,bx; test bx,bx; je +0; nop; cld; mov ds,ax
	d := (&dsCode{}).selector(3, "_far").raw(0x83, 0xc3, 0x01, 0x39, 0xdb, 0x85, 0xdb, 0x74, 0x00, 0x90, 0xfc).
		raw(0x8e, 0xd8).far()
	wantSame(t, d.run(t))
}

func TestSixteenBitAByteLoadIsNotAWordSelector(t *testing.T) {
	// mov al,[CONST word that holds the selector of segment 3]; mov ds,ax
	d := &dsCode{}
	d.refs = append(d.refs, fx.Ref16{Offset: 1, Loc: fx.OMFOffset16, Segment: "CONST"})
	d.raw(0xa0, 0xe2, 0x00, 0x8e, 0xd8).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAWindowsPrologCarriesDGROUPInAX(t *testing.T) {
	// push ds; pop ax; nop; inc bp; push bp; mov bp,sp; push ds; mov ds,ax: the far-call prolog of a Windows function.
	d := (&dsCode{}).raw(0x1e, 0x58, 0x90, 0x45, 0x55, 0x8b, 0xec, 0x1e, 0x8e, 0xd8).near()
	wantSame(t, d.run(t))
}

func TestSixteenBitAnAccessAfterABlockThatChangesDSNeedsTheLoadedSegment(t *testing.T) {
	// A far access before the load fails, one after it passes.
	d := (&dsCode{}).far().loadDS(3, "_far")
	wantDifferent(t, d.run(t), "which holds DGROUP")
}

func TestSixteenBitCodeTheWalkDoesNotReachIsUnknownWhenTheFunctionChangesDS(t *testing.T) {
	// mov ax,SEG; mov ds,ax; jmp ax; (unreached) mov ax,[_near]: a jump table's case after a load of DS.
	d := (&dsCode{}).loadDS(3, "_far").raw(0xff, 0xe0).near()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitCodeTheWalkDoesNotReachKeepsDGROUPWhenTheFunctionNeverChangesDS(t *testing.T) {
	// jmp ax; (unreached) mov ax,[_near]
	d := (&dsCode{}).raw(0xff, 0xe0).near()
	wantSame(t, d.run(t))
}

func TestSixteenBitACallKeepsDSButNotAX(t *testing.T) {
	keep := (&dsCode{}).loadDS(3, "_far").raw(0xe8, 0, 0).far()
	wantSame(t, keep.run(t))
	// mov ax,SEG; call; mov ds,ax: the callee may have changed AX.
	lose := (&dsCode{}).selector(3, "_far").raw(0xe8, 0, 0, 0x8e, 0xd8).far()
	wantDifferent(t, lose.run(t), "cannot follow")
}

func TestSixteenBitAnInstructionWithAnImplicitDestinationForgetsAX(t *testing.T) {
	// mov ax,SEG; cbw; mov ds,ax: cbw writes AX without naming it.
	d := (&dsCode{}).selector(3, "_far").raw(0x98, 0x8e, 0xd8).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitASelectorCopiedThroughAnotherRegisterReachesDS(t *testing.T) {
	d := (&dsCode{}).selector(3, "_far").raw(0x8b, 0xd8, 0x8e, 0xdb).far() // mov bx,ax; mov ds,bx
	wantSame(t, d.run(t))
}

func TestSixteenBitAWriteToHalfARegisterForgetsTheSelector(t *testing.T) {
	d := (&dsCode{}).selector(3, "_far").raw(0xb0, 0x01, 0x8e, 0xd8).far() // mov al,1; mov ds,ax
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAHalfRegisterCopyIsNotASelectorCopy(t *testing.T) {
	d := (&dsCode{}).selector(3, "_far").raw(0x8a, 0xdc, 0x8e, 0xdb).far() // mov bl,ah; mov ds,bx
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitDSLoadedFromAWordOfDGROUPThatHoldsASelector(t *testing.T) {
	d := (&dsCode{}).dgroupSelector().far()
	wantSame(t, d.run(t))
}

func TestSixteenBitLDSLeavesDSUnknown(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(0xc5, 0x37).far() // lds si,[bx]
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitASelectorIsOnlyASegmentRelocationToAProgramSegment(t *testing.T) {
	// The gate refuses a site the program relocates and the object does not fix up, so these cases cannot reach SAME
	// through the whole gate; the walk still must not name a segment for them.
	reloc := func(source ne.Source, kind ne.TargetKind) *compare16 {
		seg := ne.Segment{Relocs: map[uint16]ne.Reloc{0x11: {Source: source, Kind: kind, Segment: 3}}}
		return &compare16{img: &ne.Image{Segments: []ne.Segment{seg}}}
	}
	if got := reloc(ne.SourceSegment, ne.TargetInternal).selectorAt(1, 0x11); got != 3 {
		t.Errorf("a segment relocation to segment 3: %d", got)
	}
	if got := reloc(ne.SourceOffset, ne.TargetInternal).selectorAt(1, 0x11); got != dsUnknown {
		t.Errorf("an offset relocation: %d", got)
	}
	if got := reloc(ne.SourceSegment, ne.TargetOrdinal).selectorAt(1, 0x11); got != dsUnknown {
		t.Errorf("a relocation to an import: %d", got)
	}
	if got := reloc(ne.SourceSegment, ne.TargetInternal).selectorAt(1, 0x12); got != dsUnknown {
		t.Errorf("a site with no relocation: %d", got)
	}
	for _, seg := range []int{0, 2, -1} {
		if got := reloc(ne.SourceSegment, ne.TargetInternal).selectorAt(seg, 0x11); got != dsUnknown {
			t.Errorf("segment %d is not one of the program's: %d", seg, got)
		}
	}
}

func TestSixteenBitALongFormOfTheImmediateMoveIsNotFollowed(t *testing.T) {
	// c7 c0 ?? ?? is mov ax,imm16 in four bytes; the walk reads only the three-byte form.
	d := &dsCode{}
	d.reloc(fx.NESourceSegment, fx.NETargetInternal, 3, 2)
	d.refs = append(d.refs, fx.Ref16{Offset: 2, Loc: fx.OMFSegment, Symbol: "_far"})
	d.raw(0xc7, 0xc0, 0, 0, 0x8e, 0xd8).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitTheStackFollowsAddAndSubOfSP(t *testing.T) {
	// push ds; sub sp,4; add sp,4; push ss; pop ds; pop ds: the pushed segment 3 is on top again after the frame.
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x83, 0xec, 0x04, 0x83, 0xc4, 0x04).raw(pushSSPopDS...).
		raw(popDS...).far()
	wantSame(t, d.run(t))
}

func TestSixteenBitAWriteToSPTheWalkCannotCountLosesTheStack(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x8b, 0xe5, 0x1f).far() // mov sp,bp; pop ds
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAnOddOrNegativeAddToSPLosesTheStack(t *testing.T) {
	odd := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x83, 0xec, 0x03, 0x83, 0xc4, 0x03, 0x1f).far()
	wantDifferent(t, odd.run(t), "cannot follow")
	neg := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x83, 0xc4, 0xfe, 0x83, 0xec, 0xfe, 0x1f).far()
	wantDifferent(t, neg.run(t), "cannot follow")
}

func TestSixteenBitACallLosesTheStackBecauseTheCalleeMayPopArguments(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(pushSSPopDS...).raw(0xe8, 0, 0).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitPushaAndPopaKeepTheStackInStep(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x60, 0x61).raw(popDS...).far() // push ds; pusha; popa; pop ds
	wantSame(t, d.run(t))
}

func TestSixteenBitPushfAndPopfKeepTheStackInStep(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x9c, 0x9d).raw(popDS...).far() // push ds; pushf; popf; pop ds
	wantSame(t, d.run(t))
}

func TestSixteenBitAPushOfAMemoryWordIsAnUnknownWord(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(0xff, 0x37, 0x1f).far() // push word [bx]; pop ds
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitALoopThatPushesLosesTheStackAndTerminates(t *testing.T) {
	// L: push ax; jmp L
	d := (&dsCode{}).loadDS(3, "_far").raw(0x50, 0xeb, 0xfd)
	wantSame(t, d.run(t))
}

func TestSixteenBitAPopOfAThirtyTwoBitRegisterTakesTwoWords(t *testing.T) {
	// push ds; push ss; pop eax; pop ds: pop eax takes both words, so pop ds takes one the function did not push.
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x16, 0x66, 0x58).raw(popDS...).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAnInterruptMayChangeES(t *testing.T) {
	// mov ax,SEG; mov es,ax; int 21h; push es; pop ds
	d := (&dsCode{}).selector(3, "_far").raw(0x8e, 0xc0, 0xcd, 0x21, 0x06, 0x1f).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitLESForgetsTheRegisterItLoads(t *testing.T) {
	d := (&dsCode{}).selector(3, "_far").raw(0xc4, 0x07, 0x8e, 0xd8).far() // les ax,[bx]; mov ds,ax
	wantDifferent(t, d.run(t), "cannot follow")
}

// constWord emits the instruction bytes with a memory operand whose displacement is the CONST word at DGROUP 0xe2.
func (d *dsCode) constWord(prefix []byte, opcode ...byte) *dsCode {
	d.raw(prefix...).raw(opcode...)
	d.refs = append(d.refs, fx.Ref16{Offset: len(d.code), Loc: fx.OMFOffset16, Segment: "CONST"})
	return d.raw(0xe2, 0x00)
}

func TestSixteenBitOnlyAnAbsoluteAddressReadsASelectorFromDGROUP(t *testing.T) {
	// mov ax,[bx+CONST word]; mov ds,ax: the address depends on BX.
	d := (&dsCode{}).constWord(nil, 0x8b, 0x87).raw(0x8e, 0xd8).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitASelectorReadThroughAnotherSegmentIsNotDGROUPs(t *testing.T) {
	// mov ax,es:[CONST word]; mov ds,ax: ES holds nothing the walk knows.
	d := (&dsCode{}).constWord([]byte{0x26}, 0xa1).raw(0x8e, 0xd8).far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitASelectorIsReadFromDGROUPOnlyWhileDSHoldsDGROUP(t *testing.T) {
	// DS holds segment 3 when mov ds,[CONST word] runs, so the word read is segment 3's, not DGROUP's.
	d := (&dsCode{}).loadDS(3, "_far").dgroupSelector().far()
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitPushSPPushesAWordThePopTakesBack(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(pushDS...).raw(0x54, 0x58).raw(popDS...).far() // push ds; push sp; pop ax; pop ds
	wantSame(t, d.run(t))
}

func TestSixteenBitLDSAloneMakesTheUnreachedCodeUnknown(t *testing.T) {
	d := (&dsCode{}).raw(0xc5, 0x37, 0xff, 0xe0).near() // lds si,[bx]; jmp ax; (unreached) mov ax,[_near]
	wantDifferent(t, d.run(t), "cannot follow")
}

func TestSixteenBitAnUnmodelledInstructionLeavesTheSegmentRegistersAlone(t *testing.T) {
	d := (&dsCode{}).loadDS(3, "_far").raw(0x98).far() // cbw
	wantSame(t, d.run(t))
}
