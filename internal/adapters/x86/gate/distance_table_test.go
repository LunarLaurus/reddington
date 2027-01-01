package gate

import "testing"

func TestSwitchTablesAreReadAsDataNotAsInstructions(t *testing.T) {
	inImage := func(a uint32) bool { return a >= 0x00400000 && a < 0x00500000 }
	// ret, then three made-up addresses, then the byte table 0, 1, 2, 2 and padding.
	target := []byte{0xc3, 0x10, 0x00, 0x40, 0x00, 0x20, 0x00, 0x40, 0x00, 0x30, 0x00, 0x40, 0x00, 0, 1, 2, 2, 0x90}
	cand := []byte{0xc3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 2, 0x90}
	covered := make([]bool, len(cand))
	for i := 1; i <= 12; i++ {
		covered[i] = true
	}
	got := Measure(cand, covered, target, inImage)
	// One byte of the index table differs: one token is dropped and one inserted.
	if got.Order != 2 {
		t.Fatalf("order = %d, want 2", got.Order)
	}
	if n := len(decode(target, nil, inImage, 32)); n != 8 {
		t.Fatalf("target tokens = %d, want 1 ret, 3 addresses and 4 table bytes", n)
	}
}
