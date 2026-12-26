package gate

import (
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/x86fixture"
)

func TestARelativeFixupIntoTheFunctionItselfIsKnown(t *testing.T) {
	// jmp +2 written as a fixup to offset 0x17 of the segment, from a function at offset 0x10.
	f := object.Function{Segment: 0, Offset: 0x10, Bytes: []byte{0xE9, 0x17, 0, 0, 0, 0x90, 0x90, 0xC3}}
	fx := object.Fixup{Offset: 1, Width: 4, Relative: true, TargetSegment: 1}
	if got, ok := nearTarget(f, fx); !ok || got != 2 {
		t.Fatalf("nearTarget = %#x, %v; want 2", got, ok)
	}
	for name, other := range map[string]object.Fixup{
		"another segment": {Offset: 1, Width: 4, Relative: true, TargetSegment: 2},
		"an address":      {Offset: 1, Width: 4, TargetSegment: 1},
		"a symbol":        {Offset: 1, Width: 4, Relative: true, Symbol: "g_00000001"},
	} {
		if _, ok := nearTarget(f, other); ok {
			t.Errorf("%s was resolved", name)
		}
	}
	f.Bytes[0] = 0xE8
	if _, ok := nearTarget(f, fx); ok {
		t.Error("a call was resolved")
	}
}

// selfVerdict compares a seven byte function whose jmp has a fixup to offset 6 of its own segment (the ret) against a
// target that holds the displacement found.
func selfVerdict(t *testing.T, found byte) Verdict {
	t.Helper()
	obj := &object.Object{
		Segments: []*object.Segment{{Code: true, Length: 7}},
		Publics:  []object.Public{{Name: "_fn_00401000"}},
	}
	f := object.Function{
		Name:   "_fn_00401000",
		Bytes:  []byte{0xE9, 6, 0, 0, 0, 0x90, 0xC3},
		Mask:   []bool{false, true, true, true, true, false, false},
		Fixups: []object.Fixup{{Offset: 1, Width: 4, Relative: true, TargetSegment: 1}},
	}
	code := make([]byte, 0x300)
	copy(code, []byte{0xE9, found, 0, 0, 0, 0x90, 0xC3})
	img, err := pe.Parse(x86fixture.PE(0x400000, code))
	if err != nil {
		t.Fatal(err)
	}
	fn := Function{Name: "f", Source: "f.cpp", Address: 0x401000, Size: 7, Flags: "-3"}
	v, err := compareFunction(obj, f, fn, img, code[:7], 0, symbolResolver{})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestAJumpIntoTheFunctionItselfIsJudgedByItsDisplacement(t *testing.T) {
	// The jump lands on the ret at offset 6 from a field that ends at 5: a displacement of 1.
	if v := selfVerdict(t, 1); !v.Same || v.Masked != 0 {
		t.Errorf("the right displacement: verdict %+v", v)
	}
	if v := selfVerdict(t, 2); v.Same {
		t.Errorf("a wrong displacement was accepted: verdict %+v", v)
	}
}
