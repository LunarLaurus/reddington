package asm16

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/ne"
)

func TestInstructionsReadAsMASMSource(t *testing.T) {
	code := []byte{
		0x55,       // push bp
		0x8b, 0xec, // mov bp, sp
		0xc4, 0x5e, 0x06, // les bx, [bp+6]
		0xa1, 0x10, 0x00, // mov ax, [0010]
		0x26, 0x8b, 0x4f, 0x02, // mov cx, es:[bx+2]
		0xd1, 0xe0, // shl ax, 1
		0x73, 0x03, // jae +3
		0x35, 0xf5, 0x1b, // xor ax, 1bf5h
		0xf3, 0xa5, // rep movsw
		0x8b, 0x46, 0xfe, // mov ax, [bp-2]
		0x5d, // pop bp
		0xcb, // retf
	}
	got, _, err := Source(Function{Name: "f", Segment: 1, Offset: 0x100, Code: code}, Program{DGroup: 2,
		Data: map[int]string{0x10: "_seed"}, Code: map[int]map[int]string{}})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EXTRN _seed:WORD", "PUBLIC _f", "_f PROC FAR", "\tles bx,dword ptr [bp+6]", "\tmov ax,_seed",
		"\tmov cx,word ptr es:[bx+2]", "\tshl ax,1", "\tjae L0114", "\txor ax,1BF5h", "L0114:\n\trep movsw",
		"\tmov ax,word ptr [bp-2]", "\tret\n_f ENDP\nEND\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}

// The linker turns a far call inside a segment into "nop; push cs; call near"; the source says call far.
func TestCallsAreNamed(t *testing.T) {
	code := []byte{0x90, 0x0e, 0xe8, 0xfc, 0xfe, 0x9a, 0x00, 0x02, 0xff, 0xff, 0xca, 0x04, 0x00}
	p := Program{DGroup: 2, Code: map[int]map[int]string{1: {0x0001: "_near"}, 3: {0x0200: "_other"}},
		Relocs: map[uint16]ne.Reloc{0x106: {Source: ne.SourcePointer, Kind: ne.TargetInternal, Segment: 3, Offset: 0x200}}}
	got, _, err := Source(Function{Name: "g", Segment: 1, Offset: 0x100, Code: code}, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EXTRN _near:FAR", "EXTRN _other:FAR", "\tcall _near\n\tcall _other\n", "\tret 4\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}

// An immediate the loader fixes up is a name: DGROUP's selector, or an imported constant such as __AHINCR.
func TestFixedUpImmediatesAreNamed(t *testing.T) {
	code := []byte{0xb8, 0xff, 0xff, 0x05, 0xff, 0xff, 0xcb}
	p := Program{DGroup: 2, Imports: map[string]string{"KERNEL.114": "__AHINCR"}, Relocs: map[uint16]ne.Reloc{
		0x101: {Source: ne.SourceSegment, Kind: ne.TargetInternal, Segment: 2},
		0x104: {Source: ne.SourceOffset, Kind: ne.TargetOrdinal, Module: "KERNEL", Ordinal: 114},
	}}
	got, _, err := Source(Function{Name: "f", Segment: 1, Offset: 0x100, Code: code}, p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"EXTRN __AHINCR:ABS\n", "\tmov ax,DGROUP\n\tadd ax,__AHINCR\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}

// Only the selector of a far call may be left to the loader; the offset is then already in the instruction.
func TestAFarCallWithOnlyItsSelectorFixedUp(t *testing.T) {
	code := []byte{0x9a, 0x80, 0x3b, 0xff, 0xff, 0xcb}
	p := Program{DGroup: 2, Code: map[int]map[int]string{4: {0x3b80: "_close"}},
		Relocs: map[uint16]ne.Reloc{0x103: {Source: ne.SourceSegment, Kind: ne.TargetInternal, Segment: 4}}}
	got, _, err := Source(Function{Name: "f", Segment: 1, Offset: 0x100, Code: code}, p)
	if err != nil || !strings.Contains(got, "\tcall _close\n") {
		t.Errorf("%v\n%s", err, got)
	}
}

// Registers, overrides and what MASM would otherwise encode differently.
func TestEncodingsStayTheProgramsOwn(t *testing.T) {
	code := []byte{0x86, 0xc4, 0x36, 0xd7, 0x36, 0x8b, 0x0e, 0xd4, 0xb7, 0xcb, 0xd6, 0xfa}
	got, _, err := Source(Function{Name: "f", Segment: 1, Offset: 0x100, Code: code},
		Program{DGroup: 2, Data: map[int]string{0xb7d4: "_count"}})
	if err != nil {
		t.Fatal(err)
	}
	// the bytes after the return are not code and are left out
	for _, want := range []string{"\txchg al,ah\n\txlat byte ptr ss:[bx]\n\tmov cx,ss:_count\n\tret\n_f ENDP\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
}

func TestALongImmediateStaysLongAndTheSizeStopsAtTheCode(t *testing.T) {
	code := []byte{0x81, 0xc3, 0x10, 0x00, 0xcb, 0x90, 0x00}
	got, size, err := Source(Function{Name: "f", Segment: 1, Offset: 0x100, Code: code}, Program{DGroup: 2})
	if err != nil || size != 5 || !strings.Contains(got, "\tadd bx,word ptr 10h\n") {
		t.Errorf("%v %d\n%s", err, size, got)
	}
}

// TEST of two registers takes them in MASM's order too.
func TestARegisterTestKeepsItsEncoding(t *testing.T) {
	got, _, err := Source(Function{Name: "f", Segment: 1, Offset: 0x100, Code: []byte{0x84, 0xe0, 0xcb}}, Program{DGroup: 2})
	if err != nil || !strings.Contains(got, "\ttest ah,al\n") {
		t.Errorf("%v\n%s", err, got)
	}
}
