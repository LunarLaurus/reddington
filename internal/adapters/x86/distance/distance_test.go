package distance

import (
	"errors"
	"testing"

	"golang.org/x/arch/x86/x86asm"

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
	a := Against{Code: mk(0x8b, 0xc1, 0x48, 0xc3), Target: mk(0x8b, 0xc1, 0x40, 0xc3)} // mov eax,ecx; dec eax; ret, and inc eax in the target
	if w := a.Wrong(); a.Same() || a.Distance() <= 0 || w[2] <= w[0] || w[2] <= w[3] {
		t.Errorf("same %v, distance %v, wrong %v", a.Same(), a.Distance(), w)
	}
}

func TestLeftNamesTheKindOfDifference(t *testing.T) {
	code := func(exact, blind []string) *Code {
		c := newCode()
		for i := range exact {
			c.add(exact[i], blind[i], false)
		}
		return c
	}
	a := code([]string{"mov eax ecx", "ret"}, []string{"mov r32 r32", "ret"})
	for want, b := range map[string]*Code{
		"order":                  code([]string{"ret", "mov eax ecx"}, []string{"ret", "mov r32 r32"}),
		"registers":              code([]string{"mov edx ecx", "ret"}, []string{"mov r32 r32", "ret"}),
		"-inc r32":               code([]string{"mov eax ecx", "inc eax", "ret"}, []string{"mov r32 r32", "inc r32", "ret"}),
		"-inc r32; +mov r32 r32": code([]string{"inc eax", "ret"}, []string{"inc r32", "ret"}),
	} {
		if got := (Against{Code: a, Target: b}).Left(); got != want {
			t.Errorf("left %q, want %q", got, want)
		}
	}
	if x, y := (Against{Code: a}).Key(), (Against{Code: code([]string{"ret", "mov eax ecx"}, []string{"ret", "mov r32 r32"})}).Key(); x == y {
		t.Error("two orders have one key")
	}
}

func TestNamedGivesAnUnknownAddressWhatTheTargetUsesInItsPlace(t *testing.T) {
	c, o := newCode(), newCode()
	c.uses(x86asm.CALL, 0xe0000000)
	c.uses(x86asm.CALL, 0x401000)
	c.uses(x86asm.MOV, 0xe0001000)
	o.uses(x86asm.CALL, 0x401000)
	o.uses(x86asm.CALL, 0x402000)
	o.uses(x86asm.MOV, 0x410000)
	o.uses(x86asm.MOV, 0x410004)
	known := func(a uint32) bool { return a < 0x500000 }
	got := Against{Code: c, Target: o}.Named(known)
	if len(got) != 2 || got[0][0xe0000000] != 0x402000 || got[1][0xe0000000] != 0x402000 || got[0][0xe0001000] != 0x410000 || got[1][0xe0001000] != 0x410004 {
		t.Errorf("named %x", got)
	}
	if got := (Against{Code: o, Target: o}).Named(known); got != nil {
		t.Errorf("no address is unknown, yet %x", got)
	}
}

func TestTheCasesOfASwitchBelongToTheFunction(t *testing.T) {
	// cmp ecx,2; ja L; [xor eax,eax; mov al,[ecx+bytes];] jmp [ecx*4+table]; A: mov eax,1; ret; B: mov eax,2; ret; L: xor
	// eax,eax; ret
	jump := []byte{0xff, 0x24, 0x8d, 0x40, 0x10, 0x40, 0x00}
	cases := []byte{0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3, 0x33, 0xc0, 0xc3}
	never := func(uint32) bool { return false }
	m := make(memory, 0x90)
	copy(m, append(append([]byte{0x83, 0xf9, 0x02, 0x77, 0x13}, jump...), cases...))
	copy(m[0x40:], []byte{0x0c, 0x10, 0x40, 0, 0x12, 0x10, 0x40, 0, 0x0c, 0x10, 0x40, 0})
	target := TargetCode(m, 0x401000, never)
	if target.exact["MOV EAX 1"] != 1 || target.exact["MOV EAX 2"] != 1 || target.exact["RET"] != 3 {
		t.Errorf("without a table of bytes: %v", target.exact)
	}
	src := append(append([]byte{0x83, 0xf9, 0x02, 0x77, 0x13}, 0xff, 0x24, 0x8d, 0, 0, 0, 0), cases...)
	obj := ObjectCode(object.Function{Bytes: src, Fixups: []object.Fixup{{Offset: 8, Width: 4, Symbol: "$L1"}}})
	if !obj.SameInstructions(target) {
		t.Errorf("the same switch is not the same:\n%v\n%v", obj.exact, target.exact)
	}
	n := make(memory, 0x90) // the value is looked up in a table of bytes at 0x401030 first
	copy(n, append([]byte{0x83, 0xf9, 0x02, 0x77, 0x1b, 0x33, 0xc0, 0x8a, 0x81, 0x30, 0x10, 0x40, 0x00, 0xff, 0x24, 0x85, 0x40, 0x10, 0x40, 0x00}, cases...))
	copy(n[0x30:], []byte{1, 0, 1})
	copy(n[0x40:], []byte{0x14, 0x10, 0x40, 0, 0x1a, 0x10, 0x40, 0})
	if got := TargetCode(n, 0x401000, never); got.exact["MOV EAX 1"] != 1 || got.exact["MOV EAX 2"] != 1 {
		t.Errorf("with a table of bytes: %v", got.exact)
	}
	if got := TargetCode(m, 0x401005, never); got.exact["MOV EAX 1"] != 0 { // nothing says how long the table is
		t.Errorf("a table without a limit was followed: %v", got.exact)
	}
}

func TestTheOrderOfATableIsSeen(t *testing.T) {
	// cmp ecx,1; ja L; jmp [ecx*4+table]; A: mov eax,1; ret; B: mov eax,2; ret; L: xor eax,eax; ret; lea ecx,[ecx+0];
	// table
	code := []byte{0x83, 0xf9, 0x01, 0x77, 0x13, 0xff, 0x24, 0x8d, 0x24, 0, 0, 0, 0xb8, 1, 0, 0, 0, 0xc3, 0xb8, 2, 0, 0, 0, 0xc3, 0x33, 0xc0, 0xc3, 0x8d, 0x49, 0, 0x90, 0x90,
		0x90, 0x90, 0x90, 0x90}
	object4 := func(a, b byte) *Code {
		bytes := append(append([]byte(nil), code...), a, 0, 0, 0, b, 0, 0, 0)
		return ObjectCode(object.Function{Bytes: bytes, Fixups: []object.Fixup{{Offset: 8, Width: 4, TargetSegment: 1}, {Offset: 36, Width: 4, TargetSegment: 1}, {Offset: 40, Width: 4, TargetSegment: 1}}})
	}
	m := make(memory, 0x90)
	copy(m, code[:27])
	copy(m[8:], []byte{0x40, 0x10, 0x40, 0})
	copy(m[0x40:], []byte{0x0c, 0x10, 0x40, 0, 0x12, 0x10, 0x40, 0})
	target := TargetCode(m, 0x401000, func(uint32) bool { return false })
	if d := object4(0x0c, 0x12).Distance(target); d != 0 {
		t.Errorf("the same switch, with filling in front of its table, is %v away", d)
	}
	if d := object4(0x12, 0x0c).Distance(target); d <= 0 {
		t.Error("two cases that go the wrong way were not seen")
	}
}

func TestTheExceptionListIsNotAnAddress(t *testing.T) {
	// mov eax, fs:[0]; ret
	code := []byte{0x64, 0xa1, 0, 0, 0, 0, 0xc3}
	m := make(memory, 0x10)
	copy(m, code)
	a := ObjectCode(object.Function{Bytes: code, Fixups: []object.Fixup{{Offset: 2, Width: 4, Symbol: "__except_list"}}})
	b := TargetCode(m, 0x401000, func(uint32) bool { return false })
	if d := (Against{Code: a, Target: b}).Distance(); d != 0 {
		t.Errorf("distance %v of the same code", d)
	}
}
