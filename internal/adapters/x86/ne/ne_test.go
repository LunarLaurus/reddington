package ne

import (
	"testing"

	fx "reddington/internal/adapters/x86/x86fixture"
)

// program is two code segments and DGROUP. Segment 1 calls far into segment 2 twice through one chain (a movable target,
// entry 1), calls an imported function by ordinal and by name, and loads the selector of DGROUP.
func program() []byte {
	code1 := []byte{
		0x9a, 0, 0, 0, 0, // 0: call far entry 1
		0x9a, 0, 0, 0, 0, // 5: call far entry 1 again (same chain)
		0x9a, 0, 0, 0, 0, // 10: call far KERNEL.5
		0x9a, 0, 0, 0, 0, // 15: call far USER.MessageBox
		0xb8, 0, 0, // 20: mov ax, seg DGROUP
		0xcb,
	}
	code2 := []byte{0x90, 0x90, 0x33, 0xc0, 0xcb}
	return fx.NE([]fx.NESegment{
		{Code: true, Data: code1, Relocs: []fx.NEReloc{
			{Source: fx.NESourcePointer, Flags: fx.NETargetInternal, Sites: []uint16{1, 6}, Target1: 0xff, Target2: 1},
			{Source: fx.NESourcePointer, Flags: fx.NETargetOrdinal, Sites: []uint16{11}, Target1: 1, Target2: 5},
			{Source: fx.NESourcePointer, Flags: fx.NETargetName, Sites: []uint16{16}, Target1: 2, Target2: 13},
			{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{21}, Target1: 3, Target2: 0},
		}},
		{Code: true, Data: code2},
		{Data: []byte{1, 2, 3, 4}},
	}, []fx.NEEntry{{Segment: 2, Offset: 2}}, []string{"KERNEL", "USER"}, []string{"MessageBox"})
}

func TestSegmentsAndRelocationsAreRead(t *testing.T) {
	img, err := Parse(program())
	if err != nil {
		t.Fatal(err)
	}
	if len(img.Segments) != 3 || !img.Segments[0].Code || !img.Segments[1].Code || img.Segments[2].Code || img.AutoData != 3 {
		t.Fatalf("segments %+v", img.Segments)
	}
	if b, err := img.Bytes(2, 2, 3); err != nil || b[0] != 0x33 || b[2] != 0xcb {
		t.Fatalf("bytes of 2:0002 = % x, %v", b, err)
	}
	want := map[uint16]Reloc{
		1:  {Source: SourcePointer, Kind: TargetInternal, Segment: 2, Offset: 2, Entry: 1},
		6:  {Source: SourcePointer, Kind: TargetInternal, Segment: 2, Offset: 2, Entry: 1},
		11: {Source: SourcePointer, Kind: TargetOrdinal, Module: "KERNEL", Ordinal: 5},
		16: {Source: SourcePointer, Kind: TargetName, Module: "USER", Name: "MessageBox"},
		21: {Source: SourceSegment, Kind: TargetInternal, Segment: 3},
	}
	got := img.Segments[0].Relocs
	if len(got) != len(want) {
		t.Fatalf("relocations %+v", got)
	}
	for site, w := range want {
		if got[site] != w {
			t.Errorf("relocation at %d = %+v, want %+v", site, got[site], w)
		}
	}
}

func TestANonNEFileIsRefused(t *testing.T) {
	for _, raw := range [][]byte{nil, []byte("MZ"), append([]byte("MZ"), make([]byte, 0x40)...), fx.PE(0x400000, []byte{0xc3})} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("% x... parsed", raw[:min(len(raw), 4)])
		}
	}
}

func TestDamagedProgramsGiveErrorsNotPanics(t *testing.T) {
	raw := program()
	for n := 0; n < len(raw); n++ {
		_, _ = Parse(raw[:n])
	}
	for i := range raw {
		for _, v := range []byte{0x00, 0xff, 0x01} {
			b := append([]byte(nil), raw...)
			b[i] = v
			if img, err := Parse(b); err == nil {
				for _, s := range img.Segments {
					_, _ = img.Bytes(s.Number, 0, len(s.Data))
				}
			}
		}
	}
}

func TestAChainThatLoopsIsRefused(t *testing.T) {
	raw := fx.NE([]fx.NESegment{{Code: true, Data: make([]byte, 8), Relocs: []fx.NEReloc{
		{Source: fx.NESourceSegment, Flags: fx.NETargetInternal, Sites: []uint16{0, 2}, Target1: 1},
	}}}, nil, nil, nil)
	img, err := Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	seg := img.Segments[0]
	// Point the second site back at the first: the chain 0 -> 2 -> 0 never ends.
	at := len(raw) - 2 - 8 - len(seg.Data) + 2
	raw[at], raw[at+1] = 0, 0
	if _, err := Parse(raw); err == nil {
		t.Error("a looping chain must fail")
	}
}

func TestReadAtTakesALinearSegmentOffsetAddress(t *testing.T) {
	img, err := Parse(program())
	if err != nil {
		t.Fatal(err)
	}
	// 2:0002 is segment 2, offset 2: xor ax,ax; retf.
	got, err := img.ReadAt(2<<16|2, 3)
	if err != nil || len(got) != 3 || got[0] != 0x33 || got[2] != 0xcb {
		t.Fatalf("ReadAt(2:0002, 3) = % x, %v", got, err)
	}
	if !img.Contains(2<<16|4) || img.Contains(2<<16|5) || img.Contains(9<<16) || img.Contains(0) {
		t.Error("Contains is wrong at the end of segment 2, past the last segment or at segment 0")
	}
	if _, err := img.ReadAt(2<<16|4, 2); err == nil {
		t.Error("a read across the end of the segment was accepted")
	}
}
