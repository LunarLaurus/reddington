package libmatch

import (
	"bytes"
	"testing"

	"reddington/internal/adapters/x86/omf"
	"reddington/internal/adapters/x86/x86fixture"
)

func module(name string, code []byte, refs ...x86fixture.Ref16) omf.Module {
	return omf.Module{Name: name, Data: x86fixture.OMF16(x86fixture.Module16{Name: name, Code: code, Refs: refs})}
}

func TestEachModulesCodeIsPlacedWhereItEqualsTheTargetOutsideItsFixups(t *testing.T) {
	placed := []byte{0x55, 0x8b, 0xec, 0xb8, 0x00, 0x00, 0x5d, 0xcb, 0x90} // mov ax, offset _x: two fixup bytes
	twice := []byte{0x33, 0xc0, 0x40, 0x40, 0x40, 0x40, 0x40, 0xcb}        // found at two places
	absent := []byte{0x31, 0xdb, 0x43, 0x43, 0x43, 0x43, 0x43, 0xcb}       // nowhere
	short := []byte{0x33, 0xc0, 0xcb}                                      // too short to mean anything
	target := bytes.Repeat([]byte{0xcc}, 64)
	copy(target[10:], []byte{0x55, 0x8b, 0xec, 0xb8, 0x34, 0x12, 0x5d, 0xcb, 0x90}) // the linker filled 0x1234
	copy(target[30:], twice)
	copy(target[45:], twice)
	copy(target[60:], short)
	mods := []omf.Module{
		module("placed", placed, x86fixture.Ref16{Offset: 4, Loc: x86fixture.OMFOffset16, Symbol: "_x"}),
		module("twice", twice),
		module("absent", absent),
		module("short", short),
		{Name: "broken", Data: []byte{0x80, 0x01}},
	}
	got := Place(mods, target)
	by := map[string]Placement{}
	for _, p := range got {
		by[p.Module] = p
	}
	if p := by["placed"]; p.Verdict != Placed || len(p.At) != 1 || p.At[0] != 10 || p.Bytes != 9 {
		t.Errorf("placed: %+v", p)
	}
	if p := by["twice"]; p.Verdict != Ambiguous || len(p.At) != 2 {
		t.Errorf("twice: %+v", p)
	}
	if p := by["absent"]; p.Verdict != Absent || len(p.At) != 0 {
		t.Errorf("absent: %+v", p)
	}
	if p := by["short"]; p.Verdict != TooShort {
		t.Errorf("short: %+v", p)
	}
	if p := by["broken"]; p.Verdict != Unreadable || p.Detail == "" {
		t.Errorf("broken: %+v", p)
	}
	if len(got) != 5 {
		t.Errorf("%d placements, want one per code segment and one for the module that does not parse", len(got))
	}
}

// The linker turns a far call into the same segment into nop, push cs, call near (9a off seg -> 90 0e e8 rel): the four
// bytes the fixup fills change anyway, and the opcode becomes 90. The module is still the one the program holds.
func TestAFarCallTheLinkerMadeNearStillPlacesTheModule(t *testing.T) {
	code := []byte{0x55, 0x8b, 0xec, 0x9a, 0x00, 0x00, 0x00, 0x00, 0x5d, 0xcb}
	target := bytes.Repeat([]byte{0xcc}, 32)
	copy(target[4:], []byte{0x55, 0x8b, 0xec, 0x90, 0x0e, 0xe8, 0x34, 0x12, 0x5d, 0xcb})
	got := Place([]omf.Module{module("near", code,
		x86fixture.Ref16{Offset: 4, Loc: x86fixture.OMFPointer16, Symbol: "_g"})}, target)
	if len(got) != 1 || got[0].Verdict != Placed || got[0].At[0] != 4 {
		t.Fatalf("%+v", got)
	}
	other := append([]byte(nil), target...)
	other[7] = 0x91 // any other opcode is a difference
	if got := Place([]omf.Module{module("near", code,
		x86fixture.Ref16{Offset: 4, Loc: x86fixture.OMFPointer16, Symbol: "_g"})}, other); got[0].Verdict != Absent {
		t.Errorf("another opcode before the call: %+v", got)
	}
}

func TestTheCoveredRangesJoinThePlacedModules(t *testing.T) {
	ps := []Placement{
		{Module: "a", Verdict: Placed, At: []int{0}, Bytes: 10},
		{Module: "b", Verdict: Placed, At: []int{10}, Bytes: 6},
		{Module: "c", Verdict: Ambiguous, At: []int{40, 50}, Bytes: 8},
		{Module: "d", Verdict: Placed, At: []int{20}, Bytes: 4},
	}
	got := Covered(ps)
	if len(got) != 2 || got[0] != [2]int{0, 16} || got[1] != [2]int{20, 24} {
		t.Errorf("covered %v, want [0,16) and [20,24)", got)
	}
}
