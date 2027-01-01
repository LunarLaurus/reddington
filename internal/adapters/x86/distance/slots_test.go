package distance

import (
	"testing"

	"golang.org/x/arch/x86/x86asm"
)

// One local more moves every other in the frame. That must weigh far less than an instruction that is wrong.
func TestAMovedStackSlotWeighsLessThanAWrongInstruction(t *testing.T) {
	code := func(raw ...byte) *Code {
		c := newCode()
		for len(raw) > 0 {
			in, err := x86asm.Decode(raw, 32)
			if err != nil {
				t.Fatal(err)
			}
			c.instruction(in, func(uint32) bool { return false }, false)
			raw = raw[in.Len:]
		}
		return c
	}
	target := code(0x8b, 0x45, 0xfc, 0x89, 0x45, 0xf8) // mov eax,[ebp-4]; mov [ebp-8],eax
	moved := code(0x8b, 0x45, 0xf8, 0x89, 0x45, 0xf4)  // the same, each slot 4 lower
	wrong := code(0x8b, 0x45, 0xfc, 0x01, 0x45, 0xf8)  // add in place of the second mov
	if d, w := moved.Distance(target), wrong.Distance(target); d == 0 || d >= w {
		t.Errorf("moved %v, wrong %v", d, w)
	}
}
