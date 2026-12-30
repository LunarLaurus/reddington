package gate

import "testing"

// The instruction that is not the target's carries the weight; one that differs only in its register carries less; and
// where the target has more, the instruction after the hole is marked.
func TestWrong16PointsAtTheInstructionsThatDiffer(t *testing.T) {
	// push bp; mov bp,sp; mov ax,[bp+6]; inc ax; pop bp; retf
	target := []byte{0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x40, 0x5d, 0xcb}
	// dec ax in place of inc ax
	other := []byte{0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x48, 0x5d, 0xcb}
	got := Wrong16(other, make([]bool, len(other)), target, make([]bool, len(target)))
	if got[6] < 4 || got[0] != 0 || got[3] != 0 {
		t.Errorf("a wrong instruction: %v", got)
	}
	// mov cx,[bp+6] in place of mov ax,[bp+6]
	regs := []byte{0x55, 0x8b, 0xec, 0x8b, 0x4e, 0x06, 0x40, 0x5d, 0xcb}
	got = Wrong16(regs, make([]bool, len(regs)), target, make([]bool, len(target)))
	if got[3] <= 0 || got[3] >= 4 || got[6] != 0 {
		t.Errorf("a wrong register: %v", got)
	}
	short := []byte{0x55, 0x8b, 0xec, 0x8b, 0x46, 0x06, 0x5d, 0xcb}
	got = Wrong16(short, make([]bool, len(short)), target, make([]bool, len(target)))
	if got[6] <= 0 || got[3] != 0 {
		t.Errorf("a missing instruction: %v", got)
	}
}
