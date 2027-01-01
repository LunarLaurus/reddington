package gate

import "testing"

func TestPaddingIsNotMeasured(t *testing.T) {
	code, mask := trimPadding([]byte{0x33, 0xc0, 0xc3, 0x90, 0x90}, make([]bool, 5))
	if len(code) != 3 || len(mask) != 3 {
		t.Errorf("kept %d bytes and %d marks, want 3", len(code), len(mask))
	}
	if code, _ := trimPadding([]byte{0xe8, 0x90, 0x90, 0x90, 0x90}, []bool{false, true, true, true, true}); len(code) != 5 {
		t.Error("an operand under a relocation is not padding")
	}
}
