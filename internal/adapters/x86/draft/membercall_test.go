package draft

import (
	"testing"

	"golang.org/x/arch/x86/x86asm"
)

func TestACallThroughAMemberSlotIsKnownByItsName(t *testing.T) {
	p := &Program{imports: map[uint32]string{0x1000: "?Set@CThing@@QAEXHH@Z", 0x1004: "printf"}}
	call := func(slot int64) *inst {
		return &inst{Inst: x86asm.Inst{Op: x86asm.CALL, Args: x86asm.Args{x86asm.Mem{Disp: slot}}}}
	}
	if !p.callsMember(call(0x1000)) || p.callsMember(call(0x1004)) {
		t.Fatal("the member slot was not told apart")
	}
	l := &lifter{p: p}
	if n, ok := l.memberNeed(call(0x1000)); !ok || n != 2 {
		t.Fatalf("need %d %v", n, ok)
	}
}
