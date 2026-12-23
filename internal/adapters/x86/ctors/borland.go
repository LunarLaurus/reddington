package ctors

import (
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// BorlandDeleting is a Borland C++ destructor that takes the delete flags itself: when this is not null it decrements the
// count of live objects, calls the base destructor with flags 0 and, when bit 0 of its flags is set, releases the object.
//
//	push ebp; mov ebp,esp; [push ecx]; cmp dword [ebp+8],0; je done; mov eax,[counter]; dec dword [eax]
//	push 0; push dword [ebp+8]; call base; add esp,8; test byte [ebp+0ch],1; je done
//	push dword [ebp+8] | mov eax,[ebp+8]; mov [ebp-4],eax; push dword [ebp-4]
//	call release; pop ecx; done: [pop ecx]; pop ebp; ret
type BorlandDeleting struct {
	// Counter is the address of the pointer to the count of live objects; Base and Release are the base destructor and
	// the function that frees the object (operator delete).
	Counter, Base, Release uint32
	// Temp says this is copied to a local before the release, as a temporary in the source makes it.
	Temp bool
}

// borlandReader walks a function one instruction at a time.
type borlandReader struct {
	code []byte
	va   uint32
	at   int
}

func (r *borlandReader) next() (x86asm.Inst, bool) {
	if r.at >= len(r.code) {
		return x86asm.Inst{}, false
	}
	inst, err := x86asm.Decode(r.code[r.at:], 32)
	if err != nil || inst.Len == 0 {
		return x86asm.Inst{}, false
	}
	r.at += inst.Len
	return inst, true
}

// expect reads the next instruction and reports whether it is op with exactly the given leading arguments.
func (r *borlandReader) expect(op x86asm.Op, args ...x86asm.Arg) bool {
	inst, ok := r.next()
	if !ok || inst.Op != op {
		return false
	}
	for i, a := range args {
		if !sameArg(inst.Args[i], a) {
			return false
		}
	}
	return true
}

// sameArg compares two operands, memory operands by their address alone: the decoder's segment field is not part of it.
func sameArg(a, b x86asm.Arg) bool {
	ma, aMem := a.(x86asm.Mem)
	mb, bMem := b.(x86asm.Mem)
	if aMem && bMem {
		return ma.Base == mb.Base && ma.Index == mb.Index && ma.Scale == mb.Scale && ma.Disp == mb.Disp
	}
	return a == b
}

// target reads a direct call or branch and returns where it goes.
func (r *borlandReader) target(op x86asm.Op) (uint32, bool) {
	inst, ok := r.next()
	if !ok || inst.Op != op {
		return 0, false
	}
	rel, ok := inst.Args[0].(x86asm.Rel)
	return r.va + uint32(r.at) + uint32(int32(rel)), ok //nolint:gosec // G115: a 32-bit displacement
}

// frame is the stack slot [ebp+disp].
func frame(disp int64) x86asm.Mem { return x86asm.Mem{Base: x86asm.EBP, Disp: disp} }

// ReadBorlandDeleting decodes code, the whole function at va. The reason is "" when code is a Borland destructor of the
// shape above, and otherwise says in a few words why not.
func ReadBorlandDeleting(code []byte, va uint32) (BorlandDeleting, string) {
	var d BorlandDeleting
	r := &borlandReader{code: code, va: va}
	if !r.expect(x86asm.PUSH, x86asm.EBP) || !r.expect(x86asm.MOV, x86asm.EBP, x86asm.ESP) {
		return BorlandDeleting{}, "no ebp frame"
	}
	if r.at < len(code) && code[r.at] == 0x51 { // push ecx: room for the temporary
		d.Temp = true
		r.at++
	}
	if inst, ok := r.next(); !ok || inst.Op != x86asm.CMP || !sameArg(inst.Args[0], frame(8)) || inst.Args[1] != x86asm.Imm(0) {
		return BorlandDeleting{}, "no null test of this"
	}
	done, ok := r.target(x86asm.JE)
	if !ok {
		return BorlandDeleting{}, "no branch past the body"
	}
	inst, ok := r.next()
	if !ok || inst.Op != x86asm.MOV || inst.Args[0] != x86asm.EAX {
		return BorlandDeleting{}, "no count of live objects"
	}
	m, isMem := inst.Args[1].(x86asm.Mem)
	if !isMem || m.Base != 0 || m.Index != 0 || m.Disp <= 0 {
		return BorlandDeleting{}, "no count of live objects"
	}
	d.Counter = uint32(m.Disp) //nolint:gosec // G115: an absolute 32-bit address
	if !r.expect(x86asm.DEC, x86asm.Mem{Base: x86asm.EAX}) {
		return BorlandDeleting{}, "the count is not decremented"
	}
	if !r.expect(x86asm.PUSH, x86asm.Imm(0)) || !r.expect(x86asm.PUSH, frame(8)) {
		return BorlandDeleting{}, "the base destructor does not get this and flags 0"
	}
	if d.Base, ok = r.target(x86asm.CALL); !ok {
		return BorlandDeleting{}, "no base destructor call"
	}
	if !r.expect(x86asm.ADD, x86asm.ESP, x86asm.Imm(8)) {
		return BorlandDeleting{}, "the base destructor's arguments are not popped"
	}
	if inst, ok = r.next(); !ok || inst.Op != x86asm.TEST || !sameArg(inst.Args[0], frame(12)) || inst.MemBytes != 1 ||
		inst.Args[1] != x86asm.Imm(1) {
		return BorlandDeleting{}, "no test of flag bit 0"
	}
	if skip, ok := r.target(x86asm.JE); !ok || skip != done {
		return BorlandDeleting{}, "the flag test branches elsewhere"
	}
	if d.Temp {
		if !r.expect(x86asm.MOV, x86asm.EAX, frame(8)) || !r.expect(x86asm.MOV, frame(-4), x86asm.EAX) ||
			!r.expect(x86asm.PUSH, frame(-4)) {
			return BorlandDeleting{}, "this is not passed to the release through the local"
		}
	} else if !r.expect(x86asm.PUSH, frame(8)) {
		return BorlandDeleting{}, "this is not passed to the release"
	}
	if d.Release, ok = r.target(x86asm.CALL); !ok {
		return BorlandDeleting{}, "no release call"
	}
	if !r.expect(x86asm.POP, x86asm.ECX) {
		return BorlandDeleting{}, "the release's argument is not popped"
	}
	if done != va+uint32(r.at) { //nolint:gosec // G115: an offset inside the function
		return BorlandDeleting{}, "the branches do not skip to the return"
	}
	if d.Temp && !r.expect(x86asm.POP, x86asm.ECX) {
		return BorlandDeleting{}, "the local is not released"
	}
	if !r.expect(x86asm.POP, x86asm.EBP) || !r.expect(x86asm.RET) || r.at != len(code) {
		return BorlandDeleting{}, "no plain return at the end"
	}
	return d, ""
}

// ReadCounted decodes code, a whole function, as a Borland C++ constructor that only counts the object, and returns the
// address of the pointer to the count of live objects. The reason is "" when code is
//
//	push ebp; mov ebp,esp; mov eax,[counter]; inc dword [eax]; mov eax,[ebp+8]; pop ebp; ret
//
// and otherwise says in a few words why not.
func ReadCounted(code []byte) (uint32, string) {
	r := &borlandReader{code: code}
	if !r.expect(x86asm.PUSH, x86asm.EBP) || !r.expect(x86asm.MOV, x86asm.EBP, x86asm.ESP) {
		return 0, "no ebp frame"
	}
	inst, ok := r.next()
	if !ok || inst.Op != x86asm.MOV || inst.Args[0] != x86asm.EAX {
		return 0, "no count of live objects"
	}
	m, isMem := inst.Args[1].(x86asm.Mem)
	if !isMem || m.Base != 0 || m.Index != 0 || m.Disp <= 0 {
		return 0, "no count of live objects"
	}
	if !r.expect(x86asm.INC, x86asm.Mem{Base: x86asm.EAX}) {
		return 0, "the count is not incremented"
	}
	if !r.expect(x86asm.MOV, x86asm.EAX, frame(8)) || !r.expect(x86asm.POP, x86asm.EBP) || !r.expect(x86asm.RET) ||
		r.at != len(code) {
		return 0, "this is not returned at the end"
	}
	return uint32(m.Disp), "" //nolint:gosec // G115: an absolute 32-bit address
}

// CountedCandidate is the source of a constructor that only counts the object, under one switch set.
type CountedCandidate struct {
	// Counter is the address of the pointer to the count of live objects.
	Counter uint32
	// Form names the way the function is written; Flags is the switch set.
	Form, Flags string
}

// CountedCandidates returns one candidate per switch set: the plain function the Widget Workshop authoring guide gives,
// which counts the object and returns it.
func CountedCandidates(counter uint32, sets []string) []CountedCandidate {
	out := make([]CountedCandidate, 0, len(sets))
	for _, flags := range sets {
		out = append(out, CountedCandidate{Counter: counter, Form: "function counting the object", Flags: flags})
	}
	return out
}

// Render writes the candidate as the source of the function at address, size bytes long.
func (c CountedCandidate) Render(address uint32, size int) string {
	return fmt.Sprintf("// 0x%08x MATCH flags=%s size=%d\n\nextern int* g_%08x;\n\nvoid* fn_%08x(void* p)\n{\n"+
		"    ++*g_%08x;\n    return p;\n}\n", address, c.Flags, size, c.Counter, address, c.Counter)
}

// BorlandDeletingCandidate is one source form of a Borland destructor under one switch set.
type BorlandDeletingCandidate struct {
	Deleting BorlandDeleting
	// Form names the way the function is written; Flags is the switch set.
	Form, Flags string
}

// BorlandDeletingCandidates returns one candidate per switch set: a plain function of this and the flags, the form the
// Widget Workshop authoring guide gives for a destructor with a delete flag.
func BorlandDeletingCandidates(d BorlandDeleting, sets []string) []BorlandDeletingCandidate {
	form := "function releasing this on flag 1"
	if d.Temp {
		form += " through a temporary"
	}
	out := make([]BorlandDeletingCandidate, 0, len(sets))
	for _, flags := range sets {
		out = append(out, BorlandDeletingCandidate{Deleting: d, Form: form, Flags: flags})
	}
	return out
}

// Render writes the candidate as the source of the function at address, size bytes long.
func (c BorlandDeletingCandidate) Render(address uint32, size int) string {
	d := c.Deleting
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n\n", address, c.Flags, size)
	fmt.Fprintf(&b, "extern int* g_%08x;\nextern void fn_%08x(void* p, int flags);\nextern void fn_%08x(void* p);\n\n",
		d.Counter, d.Base, d.Release)
	fmt.Fprintf(&b, "void fn_%08x(void* p, int flags)\n{\n    if (p) {\n        --*g_%08x;\n        fn_%08x(p, 0);\n",
		address, d.Counter, d.Base)
	if d.Temp {
		fmt.Fprintf(&b, "        if (flags & 1) {\n            void* t = p;\n            fn_%08x(t);\n        }\n", d.Release)
	} else {
		fmt.Fprintf(&b, "        if (flags & 1)\n            fn_%08x(p);\n", d.Release)
	}
	b.WriteString("    }\n}\n")
	return b.String()
}
