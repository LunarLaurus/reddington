package draft

import (
	"encoding/binary"
	"reflect"
	"testing"
)

func jump(at, to uint32) []byte {
	b := []byte{0xe9, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(b[1:], to-at-5)
	return b
}

// pieces is a program of functions at offsets from 0x401000, and the list a disassembler would make of it.
func pieces(parts map[uint32][]byte) (memory, []uint32) {
	m := memory{make([]byte, 0xf200)}
	for i := range m.code[:0x1000] {
		m.code[i] = 0xcc
	}
	var starts []uint32
	for off := uint32(0); off < 0x1000; off++ {
		if b := parts[off]; b != nil {
			copy(m.code[off:], b)
			starts = append(starts, 0x401000+off)
		}
	}
	return m, starts
}

func TestBlocksOfOtherFunctionsAreFound(t *testing.T) {
	je := []byte{0x0f, 0x84, 0, 0, 0, 0}
	binary.LittleEndian.PutUint32(je[2:], 0x401100-0x401008)
	m, starts := pieces(map[uint32][]byte{
		0x00:  join2([]byte{0x85, 0xc9}, je, []byte{0x33, 0xc0, 0xc3}),   // test ecx,ecx; je 0x401100; xor eax,eax; ret
		0x100: {0xb8, 1, 0, 0, 0, 0xc3},                                  // a conditional jump leads here: a block
		0x20:  join2([]byte{0x56, 0x8b, 0xf1}, jump(0x401023, 0x401120)), // push esi; mov esi,ecx; jmp 0x401120
		0x120: {0x8b, 0xc6, 0x5e, 0xc3},                                  // mov eax,esi; pop esi; ret: goes on with esi: a block
		0x40:  jump(0x401040, 0x401140),                                  // a tail jump
		0x140: {0x33, 0xc0, 0xc3},                                        // to a function that needs nothing: stays one
		0x60:  join2([]byte{0x56}, jump(0x401061, 0x401160)),
		0x160: {0x8b, 0xc6, 0x5e, 0xc3}, // like a block, but a table holds its address
		0x80:  join2(call(0x401080, 0x401180), jump(0x401085, 0x401180)),
		0x180: {0x8b, 0xc6, 0xc3}, // like a block, but it is called
	})
	binary.LittleEndian.PutUint32(m.code[0xf010:], 0x401160)
	got := Fragments(m, starts)
	if want := map[uint32]bool{0x401100: true, 0x401120: true}; !reflect.DeepEqual(got, want) {
		t.Errorf("fragments %v, want %v", got, want)
	}
	real, parts := Functions(m, starts)
	if len(real) != 8 || len(parts) != 2 {
		t.Errorf("%d functions and %d fragments: %x", len(real), len(parts), real)
	}
	// With its blocks known, the first function can be drafted, and does not seem to leave.
	files, err := NewProgram(m, real, nil, true).Draft(0x401000)
	if err != nil || len(files) == 0 {
		t.Fatalf("the owner of a block was not drafted: %v", err)
	}
}

func TestACalledFunctionThatTheTableLacksIsAdded(t *testing.T) {
	m, starts := pieces(map[uint32][]byte{0: join2(call(0x401000, 0x401080), []byte{0xc3})})
	copy(m.code[0x80:], join2(call(0x401080, 0x4010c0), []byte{0xc3})) // not in the table, and calls another one
	copy(m.code[0xc0:], []byte{0xc3})
	got, _ := Functions(m, starts)
	if want := []uint32{0x401000, 0x401080, 0x4010c0}; !reflect.DeepEqual(got, want) {
		t.Errorf("functions %x, want %x", got, want)
	}
}
