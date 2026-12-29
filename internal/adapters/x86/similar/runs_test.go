package similar

import "testing"

func TestARunIsFoundInsideAnotherFunction(t *testing.T) {
	none := func(uint32) bool { return false }
	lines := func(code ...byte) []Line {
		l, ok := Lines(code, 0x401000, none)
		if !ok {
			t.Fatal("does not decode")
		}
		return l
	}
	// mov eax,[esp+4]; inc eax; shl eax,2; dec eax
	shared := []byte{0x8b, 0x44, 0x24, 0x04, 0x40, 0xc1, 0xe0, 0x02, 0x48}
	// the same with ecx and another stack offset
	other := []byte{0x8b, 0x4c, 0x24, 0x08, 0x41, 0xc1, 0xe1, 0x02, 0x49}
	target := lines(append(append([]byte{0x90}, shared...), 0xc3)...)
	got := Runs(1, target, map[uint32][]Line{2: lines(append([]byte{0x50, 0x50}, other...)...)}, 3)
	if len(got) != 1 || got[0].At != 1 || got[0].DonorAt != 2 || got[0].Count != 4 || got[0].Bytes != 9 || got[0].Exact {
		t.Fatalf("got %+v", got)
	}
	got = Runs(1, target, map[uint32][]Line{3: lines(shared...)}, 3)
	if len(got) != 1 || !got[0].Exact || got[0].Count != 4 {
		t.Fatalf("got %+v", got)
	}
}
