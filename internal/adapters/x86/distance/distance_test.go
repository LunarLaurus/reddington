package distance

import (
	"errors"
	"testing"

	"reddington/internal/adapters/x86/object"
)

type memory []byte

func (m memory) ReadAt(a uint32, n int) ([]byte, error) {
	if int(a)-0x401000+n > len(m) || a < 0x401000 {
		return nil, errors.New("outside")
	}
	return m[a-0x401000:][:n], nil
}
func (m memory) Contains(a uint32) bool { return a >= 0x401000 && a < 0x402000 }

func TestTheDistanceLooksPastAddressesAndMovedBlocks(t *testing.T) {
	// test ecx,ecx; je L; mov eax,[00401080]; ret; L: xor eax,eax; ret
	obj := object.Function{Bytes: []byte{0x85, 0xc9, 0x74, 0x06, 0xa1, 0, 0, 0, 0, 0xc3, 0x33, 0xc0, 0xc3, 0x90},
		Fixups: []object.Fixup{{Offset: 5, Width: 4, Symbol: "g"}}}
	// the same with L moved to 0x401020 and the jump inverted: jne A; jmp L; A: ...
	m := make(memory, 0x90)
	copy(m, []byte{0x85, 0xc9, 0x75, 0x02, 0xeb, 0x1a, 0xa1, 0x80, 0x10, 0x40, 0, 0xc3})
	copy(m[0x20:], []byte{0x33, 0xc0, 0xc3})
	none := func(uint32) bool { return false }
	a, b := ObjectCode(obj), TargetCode(m, 0x401000, none)
	if d := a.Distance(b); d != 0 || !a.SameInstructions(b) || a.Shape() != b.Shape() {
		t.Errorf("distance %v\n%s\n%s", d, a.Shape(), b.Shape())
	}
	m[0x21] = 0xc9 // xor ecx,ecx: another register
	c := TargetCode(m, 0x401000, none)
	reg := a.Distance(c)
	if reg <= 0 || a.SameInstructions(c) || a.Shape() != c.Shape() {
		t.Errorf("another register: distance %v", reg)
	}
	m[0x20] = 0x2b // sub ecx,ecx: another instruction
	if d := a.Distance(TargetCode(m, 0x401000, none)); d <= reg {
		t.Errorf("another instruction is no further (%v) than another register (%v)", d, reg)
	}
	if d := a.Distance(TargetCode(m, 0x401000, func(x uint32) bool { return x == 0x401020 })); d == 0 {
		t.Error("a jump to another function was followed")
	}
}

func TestTheDistanceSeesAWrongAddressAndAWrongWay(t *testing.T) {
	// test ecx,ecx; je L; mov eax,[g]; ret; L: xor eax,eax; ret
	code := []byte{0x85, 0xc9, 0x74, 0x06, 0xa1, 0, 0, 0, 0, 0xc3, 0x33, 0xc0, 0xc3}
	obj := func(symbol string, jump byte) *Code {
		b := append([]byte(nil), code...)
		b[2] = jump
		return ObjectCode(object.Function{Bytes: b, Fixups: []object.Fixup{{Offset: 5, Width: 4, Symbol: symbol}}})
	}
	m := make(memory, 0x90)
	copy(m, code)
	copy(m[5:], []byte{0x80, 0x10, 0x40, 0})
	target := TargetCode(m, 0x401000, func(uint32) bool { return false })
	if d := obj("?g_00401080@@3HA", 0x74).Distance(target); d != 0 {
		t.Errorf("the same function is %v away", d)
	}
	if d := obj("?g_00401084@@3HA", 0x74).Distance(target); d <= 0 {
		t.Error("another global was not seen")
	}
	if d := obj("?g_00401080@@3HA", 0x75).Distance(target); d <= 0 {
		t.Error("the opposite condition was not seen")
	}
}

func TestAWrongRegisterWeighsLessThanAWrongInstruction(t *testing.T) {
	mk := func(b ...byte) *Code { return ObjectCode(object.Function{Bytes: b}) }
	want := mk(0x8b, 0xc1, 0x40, 0x40, 0xc3)    // mov eax,ecx; inc eax; inc eax; ret
	renamed := mk(0x8b, 0xd1, 0x42, 0x42, 0xc3) // the same in edx
	other := mk(0x8b, 0xc1, 0x40, 0x48, 0xc3)   // one inc is a dec
	if a, b := renamed.Distance(want), other.Distance(want); a <= 0 || a >= b {
		t.Errorf("three wrong registers count %v, one wrong instruction %v", a, b)
	}
}

func TestTheMeasureSaysWhichInstructionIsWrong(t *testing.T) {
	mk := func(b ...byte) *Code { return ObjectCode(object.Function{Bytes: b}) }
	a := Against{mk(0x8b, 0xc1, 0x48, 0xc3), mk(0x8b, 0xc1, 0x40, 0xc3)} // mov eax,ecx; dec eax; ret, and inc eax in the target
	if w := a.Wrong(); a.Same() || a.Distance() <= 0 || w[2] <= w[0] || w[2] <= w[3] {
		t.Errorf("same %v, distance %v, wrong %v", a.Same(), a.Distance(), w)
	}
}
