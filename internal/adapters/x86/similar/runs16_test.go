package similar

import "testing"

func TestARunIsFoundInsideAnother16BitFunction(t *testing.T) {
	lines := func(site int, code ...byte) []Line {
		l, ok := Lines16(code, 0x10000, func(at int) (uint32, bool) { return 0x20000, site >= 0 && at == site })
		if !ok {
			t.Fatal("does not decode")
		}
		return l
	}
	// mov ax,[bp+4]; inc ax; mov bx,[0x1234]; dec ax
	shared := []byte{0x8b, 0x46, 0x04, 0x40, 0x8b, 0x1e, 0x34, 0x12, 0x48}
	// the same with cx, another stack offset and another global
	other := []byte{0x8b, 0x4e, 0x08, 0x41, 0x8b, 0x1e, 0x78, 0x56, 0x49}
	target := lines(-1, append(append([]byte{0x90}, shared...), 0xcb)...)
	got := Runs(1, target, map[uint32][]Line{2: lines(-1, append([]byte{0x50, 0x50}, other...)...)}, 3)
	if len(got) != 1 || got[0].At != 1 || got[0].DonorAt != 2 || got[0].Count != 4 || got[0].Bytes != 9 || got[0].Exact {
		t.Fatalf("got %+v", got)
	}
	got = Runs(1, target, map[uint32][]Line{3: lines(-1, shared...)}, 3)
	if len(got) != 1 || !got[0].Exact || got[0].Count != 4 {
		t.Fatalf("got %+v", got)
	}
}
