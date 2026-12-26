package gate

import (
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

// The object holds two routines of one segment, _fn_00401000 at offset 0 and _fn_00401020 at offset 0x20, and a third
// public _fn_00401030 at 0x30. The function under test is the first: six bytes, an opcode, a fixup to offset to, a ret.
const moduleBase = 0x401000

// moduleVerdict compares the first routine against a target that holds the displacement found. symbols is the project's
// symbol map; nil means none.
func moduleVerdict(t *testing.T, opcode byte, to uint32, found byte, symbols map[string]uint32, maxMasked int) Verdict {
	t.Helper()
	return moduleVerdictAfter(t, []byte{opcode}, to, found, symbols, maxMasked)
}

// moduleVerdictAfter is moduleVerdict for a jump whose opcode is the bytes lead, such as 0F 84 for a conditional jump.
func moduleVerdictAfter(t *testing.T, lead []byte, to uint32, found byte, symbols map[string]uint32,
	maxMasked int) Verdict {
	t.Helper()
	at := len(lead)
	obj := &object.Object{
		Segments: []*object.Segment{{Code: true, Length: 0x40}},
		Publics: []object.Public{{Name: "_fn_00401000"}, {Name: "_fn_00401020", Offset: 0x20},
			{Name: "_fn_00401030", Offset: 0x30}},
	}
	mask := make([]bool, at+5)
	for i := at; i < at+4; i++ {
		mask[i] = true
	}
	f := object.Function{
		Name:   "_fn_00401000",
		Bytes:  append(append(append([]byte{}, lead...), byte(to), 0, 0, 0), 0xC3),
		Mask:   mask,
		Fixups: []object.Fixup{{Offset: uint32(at), Width: 4, Relative: true, TargetSegment: 1}},
	}
	code := make([]byte, 0x300)
	copy(code, append(append(append([]byte{}, lead...), found, 0, 0, 0), 0xC3))
	img, err := pe.Parse(x86fixture.PE(0x400000, code))
	if err != nil {
		t.Fatal(err)
	}
	fn := Function{Name: "f", Source: "f.cpp", Address: moduleBase, Size: at + 5, Flags: "-3"}
	v, err := compareFunction(obj, f, fn, img, code[:at+5], maxMasked, symbolResolver{explicit: symbols})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// known is the project's symbol map: both routines at the addresses their names spell.
var known = map[string]uint32{"fn_00401000": 0x401000, "fn_00401020": 0x401020, "fn_00401030": 0x401030}

func TestAJumpToTheEntryOfAMappedRoutineIsComparedExactly(t *testing.T) {
	// A jump to offset 0x20 from a field that ends at 5: a displacement of 0x1B.
	if v := moduleVerdict(t, 0xE9, 0x20, 0x1B, known, 0); !v.Same || v.Masked != 0 {
		t.Errorf("the right displacement: verdict %+v", v)
	}
}

func TestAConditionalJumpToTheEntryOfAMappedRoutineIsComparedExactly(t *testing.T) {
	// jz (0F 84) to offset 0x20 from a field that ends at 6: a displacement of 0x1A.
	jz := []byte{0x0F, 0x84}
	if v := moduleVerdictAfter(t, jz, 0x20, 0x1A, known, 0); !v.Same || v.Masked != 0 {
		t.Errorf("the right displacement: verdict %+v", v)
	}
	if v := moduleVerdictAfter(t, jz, 0x20, 0x2A, known, 0); v.Same {
		t.Errorf("a conditional jump elsewhere was accepted: verdict %+v", v)
	}
	if v := moduleVerdictAfter(t, jz, 0x20, 0x1A, nil, 0); v.Same || v.Masked != 4 {
		t.Errorf("with no symbol map: verdict %+v, want it masked", v)
	}
}

func TestAMapKeyThatSpellsTheNameExactlyIsFound(t *testing.T) {
	// The object's publics carry the C underscore; this map keeps it, so only the exact name finds an entry.
	exact := map[string]uint32{"_fn_00401000": 0x401000, "_fn_00401020": 0x401020, "_fn_00401030": 0x401030}
	if v := moduleVerdict(t, 0xE9, 0x20, 0x1B, exact, 0); !v.Same || v.Masked != 0 {
		t.Errorf("the right displacement: verdict %+v", v)
	}
	if v := moduleVerdict(t, 0xE9, 0x20, 0x2B, exact, 0); v.Same {
		t.Errorf("a jump elsewhere was accepted: verdict %+v", v)
	}
}

func TestAJumpToTheEntryOfAnotherRoutineThanTheObjectsIsDifferent(t *testing.T) {
	// The target jumps to 0x401030 (displacement 0x2B), the object to 0x401020.
	if v := moduleVerdict(t, 0xE9, 0x20, 0x2B, known, 0); v.Same {
		t.Errorf("a jump elsewhere was accepted: verdict %+v", v)
	}
}

func TestAJumpIntoTheMiddleOfARoutineIsMaskedNotSame(t *testing.T) {
	v := moduleVerdict(t, 0xE9, 0x22, 0x1D, known, 0)
	if v.Same || v.Masked != 4 {
		t.Errorf("a jump two bytes into fn_00401020: verdict %+v, want it masked", v)
	}
}

func TestAJumpToANameTheProjectDoesNotMapIsMasked(t *testing.T) {
	// The name the candidate source spells is not trusted: with no symbol map, or one that lacks the routine, nothing is known.
	for name, symbols := range map[string]map[string]uint32{
		"no map":                         nil,
		"a map without":                  {"fn_00401000": 0x401000},
		"a map that places it elsewhere": {"fn_00401000": 0x401000, "fn_00401020": 0x401100},
	} {
		if v := moduleVerdict(t, 0xE9, 0x20, 0x1B, symbols, 0); v.Same || v.Masked != 4 {
			t.Errorf("%s: verdict %+v, want it masked", name, v)
		}
	}
}

// A call into a named routine takes the path it had before module jumps were judged: its four bytes are masked.
func TestACallToANamedRoutineIsMaskedAsBefore(t *testing.T) {
	v := moduleVerdict(t, 0xE8, 0x20, 0x1B, known, 0)
	if v.Same || v.Masked != 4 {
		t.Errorf("a call: verdict %+v, want four masked bytes", v)
	}
	if v := moduleVerdict(t, 0xE8, 0x20, 0x1B, known, 4); !v.Same {
		t.Errorf("a call with four masked bytes allowed: verdict %+v, want SAME as before", v)
	}
	if v := moduleVerdict(t, 0xE8, 0x20, 0x77, known, 4); !v.Same {
		t.Errorf("the masked displacement of a call is not compared, as before: verdict %+v", v)
	}
}
