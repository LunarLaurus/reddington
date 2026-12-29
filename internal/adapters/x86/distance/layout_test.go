package distance

import (
	"strconv"
	"testing"

	"reddington/internal/adapters/x86/object"
)

// layoutCode makes the two spellings of one function that run the same instructions and lie differently.
func layoutCode(t *testing.T) (inline, moved *Code) {
	t.Helper()
	// test ecx,ecx; je L; mov eax,1; ret; L: xor eax,eax; ret
	inline = ObjectCode(object.Function{Bytes: []byte{0x85, 0xc9, 0x74, 0x06, 0xb8, 1, 0, 0, 0, 0xc3, 0x33, 0xc0, 0xc3}})
	// test ecx,ecx; jne A; xor eax,eax; ret; A: mov eax,1; ret
	moved = ObjectCode(object.Function{Bytes: []byte{0x85, 0xc9, 0x75, 0x03, 0x33, 0xc0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3}})
	if inline.Distance(moved) != 0 || !inline.SameInstructions(moved) {
		t.Fatalf("the two do not run the same instructions: distance %v", inline.Distance(moved))
	}
	return inline, moved
}

// Blocks in another place are no difference of instructions, and a search still needs a step towards the target's.
func TestWhereTheBlocksLieIsAStepWhenTheInstructionsAgree(t *testing.T) {
	inline, moved := layoutCode(t)
	if d := (Against{Code: inline, Target: inline}).Distance(); d != 0 {
		t.Errorf("a function against itself: %v", d)
	}
	a := Against{Code: inline, Target: moved}
	if d := a.Distance(); d <= 0 || d > mostLayout {
		t.Errorf("another layout: distance %v, want above 0 and at most %v", d, mostLayout)
	}
	if !a.Same() {
		t.Error("another layout is not another instruction")
	}
}

// The target's own function is read the same way: the same layout is no step, another one is.
func TestTheTargetsLayoutIsReadToo(t *testing.T) {
	inline, moved := layoutCode(t)
	m := make(memory, 0x20)
	copy(m, []byte{0x85, 0xc9, 0x75, 0x03, 0x33, 0xc0, 0xc3, 0xb8, 1, 0, 0, 0, 0xc3})
	target := TargetCode(m, 0x401000, func(uint32) bool { return false })
	if d := (Against{Code: moved, Target: target}).Distance(); d != 0 {
		t.Errorf("the same layout: %v", d)
	}
	if d := (Against{Code: inline, Target: target}).Distance(); d <= 0 || d > mostLayout {
		t.Errorf("another layout: %v", d)
	}
}

// The step is a tiebreak: it grows with the layouts' difference, never past mostLayout, and counts for nothing once an
// instruction differs.
func TestTheLayoutStepIsBoundedAndOnlyBreaksTies(t *testing.T) {
	big, none := newCode(), newCode()
	for i := range 100 {
		big.layout["a"+strconv.Itoa(i)+"\nb"] = 1
	}
	if d := (Against{Code: big, Target: none}).Distance(); d != mostLayout {
		t.Errorf("a very different layout: %v, want %v", d, mostLayout)
	}
	one := newCode()
	one.layout["a\nb"] = 1
	if d := (Against{Code: one, Target: none}).Distance(); d != layoutStep {
		t.Errorf("one pair of neighbours: %v, want %v", d, float64(layoutStep))
	}
	other := ObjectCode(object.Function{Bytes: []byte{0x33, 0xc0, 0xc3}})
	same, _ := layoutCode(t)
	if got, want := (Against{Code: same, Target: other}).Distance(), same.Distance(other); got != want {
		t.Errorf("a difference of instructions: %v, want the instructions' own %v", got, want)
	}
}
