package twins

import "testing"

// Two copies of one accessor for types of different sizes: the displacement, the constant and the callee differ.
func TestRetarget(t *testing.T) {
	inImage := func(v uint32) bool { return v >= 0x400000 && v < 0x500000 }
	// push 0x14; call f; mov eax,[eax+0x14]; ret
	a := []byte{0x6a, 0x14, 0xe8, 0xf9, 0x0f, 0x00, 0x00, 0x8b, 0x40, 0x14, 0xc3}
	b := []byte{0x6a, 0x1c, 0xe8, 0xf9, 0x1f, 0x00, 0x00, 0x8b, 0x40, 0x1c, 0xc3}
	ka, na, ok1 := Skeleton(a, 0x401000)
	kb, nb, ok2 := Skeleton(b, 0x402000)
	if !ok1 || !ok2 || ka != kb {
		t.Fatalf("skeletons differ: %q %q", ka, kb)
	}
	pairs, delta, ok := Retarget(na, nb, inImage, inImage)
	if !ok || delta != 8 {
		t.Fatalf("delta %d ok %v", delta, ok)
	}
	if pairs[0x402000] != 0x404000 {
		t.Fatalf("pairs %x from %x to %x", pairs, na, nb)
	}
	if got := Resize("char value[8]; char n[0x2]; int x[8];", delta); got != "char value[16]; char n[10]; int x[8];" {
		t.Fatalf("resized %q", got)
	}
}
