package gate

import (
	"testing"

	"reddington/internal/adapters/x86/object"
)

func TestACleanupRoutineIsSelectedByItsPosition(t *testing.T) {
	// Two routines and a handler: "lea ecx,[ebp-4]; jmp", "ret", "mov eax,imm; jmp".
	data := []byte{0x8d, 0x4d, 0xfc, 0xe9, 0, 0, 0, 0, 0xc3, 0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0}
	obj := &object.Object{Segments: []*object.Segment{
		{Name: ".text", Code: true},
		{Name: cleanupSegment, Code: true, Length: uint32(len(data)), Data: data, Mask: make([]bool, len(data)),
			Fixups: []object.Fixup{{Offset: 4, Width: 4, Symbol: "a"}, {Offset: 15, Width: 4, Symbol: "b"}}},
	}}
	parent := object.Function{Name: "p", Fixups: []object.Fixup{{Offset: 1, Width: 4, TargetSegment: 2}}}
	for index, want := range []struct{ offset, size, fixups int }{{0, 8, 1}, {8, 1, 0}, {9, 10, 1}} {
		f, err := selectCleanup(obj, parent, index)
		if err != nil {
			t.Fatal(err)
		}
		if int(f.Offset) != want.offset || len(f.Bytes) != want.size || len(f.Fixups) != want.fixups {
			t.Errorf("routine %d: offset %d, %d bytes, %d fixups", index, f.Offset, len(f.Bytes), len(f.Fixups))
		}
	}
	if _, err := selectCleanup(obj, parent, 3); err == nil {
		t.Error("a routine past the end was selected")
	}
}

func TestARetThatABranchJumpsToStaysInItsRoutine(t *testing.T) {
	// "test al,al; je +5; jmp rel32; ret" is one routine, then a second "ret".
	data := []byte{0x84, 0xc0, 0x74, 0x05, 0xe9, 0, 0, 0, 0, 0xc3, 0xc3}
	ends, err := routineEnds(&object.Segment{Length: uint32(len(data)), Data: data, Mask: make([]bool, len(data))})
	if err != nil {
		t.Fatal(err)
	}
	if len(ends) != 2 || ends[0] != 10 || ends[1] != 11 {
		t.Errorf("ends %v", ends)
	}
}
