package ctors

import (
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Deleting is a Visual C++ scalar deleting destructor: the destructor called on this, then, when bit 0 of the flags
// argument is set, the object released, and this returned.
//
//	push esi; mov esi,ecx; call dtor; test byte [esp+8],1; je done; push esi; call release; [add esp,4 | pop ecx]
//	done: mov eax,esi; pop esi; ret 4
type Deleting struct {
	// Dtor is the destructor's address; Release is the function that frees the object (operator delete).
	Dtor, Release uint32
	// ReleasePops says nothing cleans up after the release call, so it pops its own argument (__stdcall).
	ReleasePops bool
}

// ReadDeleting decodes code, the whole function at va. The reason is "" when code is a scalar deleting destructor, and
// otherwise says in a few words why not.
func ReadDeleting(code []byte, va uint32) (Deleting, string) {
	var d Deleting
	at := 0
	next := func() (x86asm.Inst, bool) {
		if at >= len(code) {
			return x86asm.Inst{}, false
		}
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 {
			return x86asm.Inst{}, false
		}
		at += inst.Len
		return inst, true
	}
	target := func(inst x86asm.Inst) (uint32, bool) {
		rel, ok := inst.Args[0].(x86asm.Rel)
		return va + uint32(at) + uint32(int32(rel)), ok //nolint:gosec // G115: a 32-bit displacement
	}
	step := func(why string, ok func(x86asm.Inst) bool) string {
		inst, decoded := next()
		if !decoded || !ok(inst) {
			return why
		}
		return ""
	}
	is := func(op x86asm.Op, args ...x86asm.Arg) func(x86asm.Inst) bool {
		return func(inst x86asm.Inst) bool {
			if inst.Op != op {
				return false
			}
			for i, a := range args {
				if inst.Args[i] != a {
					return false
				}
			}
			return true
		}
	}
	if why := step("this is not kept in esi", is(x86asm.PUSH, x86asm.ESI)); why != "" {
		return Deleting{}, why
	}
	if why := step("this is not kept in esi", is(x86asm.MOV, x86asm.ESI, x86asm.ECX)); why != "" {
		return Deleting{}, why
	}
	inst, ok := next()
	if !ok || inst.Op != x86asm.CALL {
		return Deleting{}, "no destructor call"
	}
	if d.Dtor, ok = target(inst); !ok {
		return Deleting{}, "an indirect destructor call"
	}
	// test byte ptr [esp+8], 1: bit 0 of the flags, the one argument, above esi and the return address
	flagTest := func(inst x86asm.Inst) bool {
		m, isMem := inst.Args[0].(x86asm.Mem)
		v, isImm := inst.Args[1].(x86asm.Imm)
		return inst.Op == x86asm.TEST && isMem && m.Base == x86asm.ESP && m.Index == 0 && m.Disp == 8 &&
			inst.MemBytes == 1 && isImm && v == 1
	}
	if why := step("no test of flag bit 0", flagTest); why != "" {
		return Deleting{}, why
	}
	inst, ok = next()
	if !ok || inst.Op != x86asm.JE {
		return Deleting{}, "no branch over the release"
	}
	skipTo, _ := target(inst)
	if why := step("this is not passed to the release", is(x86asm.PUSH, x86asm.ESI)); why != "" {
		return Deleting{}, why
	}
	if inst, ok = next(); !ok || inst.Op != x86asm.CALL {
		return Deleting{}, "no release call"
	}
	if d.Release, ok = target(inst); !ok {
		return Deleting{}, "an indirect release call"
	}
	d.ReleasePops = true
	if inst, ok = next(); ok && (inst.Op == x86asm.ADD && inst.Args[0] == x86asm.ESP && inst.Args[1] == x86asm.Imm(4) ||
		inst.Op == x86asm.POP && inst.Args[0] == x86asm.ECX) {
		d.ReleasePops = false
	} else if ok {
		at -= inst.Len // not a cleanup: read it again as the return
	}
	if skipTo != va+uint32(at) { //nolint:gosec // G115: an offset inside the function
		return Deleting{}, "the branch does not skip just the release"
	}
	for _, s := range []struct {
		why string
		ok  func(x86asm.Inst) bool
	}{
		{"this is not returned", is(x86asm.MOV, x86asm.EAX, x86asm.ESI)},
		{"esi is not restored", is(x86asm.POP, x86asm.ESI)},
		{"no ret 4", is(x86asm.RET, x86asm.Imm(4))},
	} {
		if why := step(s.why, s.ok); why != "" {
			return Deleting{}, why
		}
	}
	if at != len(code) {
		return Deleting{}, "more after the return"
	}
	return d, ""
}

// DeletingCandidate is one source form of a deleting destructor under one switch set.
type DeletingCandidate struct {
	Deleting Deleting
	// Form names the way the function is written; Flags is the switch set.
	Form, Flags string
}

// DeletingCandidates returns one candidate per switch set: a member function of a struct that calls the destructor by
// its address, releases this when bit 0 of its argument is set, and returns this.
func DeletingCandidates(d Deleting, sets []string) []DeletingCandidate {
	out := make([]DeletingCandidate, 0, len(sets))
	for _, flags := range sets {
		out = append(out, DeletingCandidate{Deleting: d, Form: "member releasing this on flag 1", Flags: flags})
	}
	return out
}

// Render writes the candidate as the source of the function at address, size bytes long.
func (c DeletingCandidate) Render(address uint32, size int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", address, c.Flags, size)
	conv := ""
	if c.Deleting.ReleasePops {
		conv = "__stdcall "
	}
	fmt.Fprintf(&b, "extern void %sfn_%08x(void*);\n\n", conv, c.Deleting.Release)
	fmt.Fprintf(&b, "struct S\n{\n    void fn_%08x();\n    S* fn_%08x(unsigned int);\n};\n\n", c.Deleting.Dtor, address)
	fmt.Fprintf(&b, "S* S::fn_%08x(unsigned int p0)\n{\n    fn_%08x();\n    if (p0 & 1)\n        fn_%08x(this);\n"+
		"    return this;\n}\n", address, c.Deleting.Dtor, c.Deleting.Release)
	return b.String()
}
