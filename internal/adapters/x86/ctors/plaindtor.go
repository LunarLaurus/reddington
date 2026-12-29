package ctors

import (
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Borland C++ writes a destructor without a virtual table with the count of live objects and the delete flag around what
// the source says. Two layouts come out of it. A destructor the source writes counts before it tests this:
//
//	mov eax,[counter]; dec [eax]; cmp [ebp+8],0; je done; body; test [ebp+0ch],1; je done; push [ebp+8]; call delete
//
// A destructor the compiler writes for a class tests this first and counts once for itself and once for every base whose
// destructor is empty and inline, then destroys the members and the other base:
//
//	cmp [ebp+8],0; je done; (mov eax,[counter]; dec [eax])+; push 2; mov eax,[ebp+8]; add eax,off; push eax; call ...
//
// Both are ordinary classes in the source, so the candidates say the class and nothing of the counter or the flags.

// PlainDtor is what ReadPlainDtor reads from such a destructor.
type PlainDtor struct {
	Counter, Release uint32
	// Written says the source writes the destructor; otherwise the compiler does.
	Written bool
	// Body are the statements of a written destructor.
	Body []DtorStatement
	// EmptyBases is how many empty inline bases a destructor of the compiler's counts, Members what it destroys, in the
	// order the code does, and Base the destructor of a base that has one, or 0.
	EmptyBases int
	Members    []DtorMember
	Base       uint32
}

// DtorStatement is one statement of a written destructor: a call, or the deletion of a global pointer.
type DtorStatement struct {
	// Call is the function called, 0 for a deletion.
	Call uint32
	// Global is the pointer deleted; Dtor is its class's destructor, 0 for plain memory. Cleared says it is then set to
	// null, and Tested that the source tests it first.
	Global, Dtor    uint32
	Cleared, Tested bool
}

// DtorMember is a member with a destructor, Offset bytes into the object.
type DtorMember struct {
	Offset int64
	Dtor   uint32
}

func (r *borlandReader) peek() (x86asm.Inst, bool) {
	at := r.at
	inst, ok := r.next()
	r.at = at
	return inst, ok
}

// count reads "mov eax,[counter]; inc|dec [eax]" and returns the counter's address. It moves only when all of it is there.
func (r *borlandReader) count(op x86asm.Op) (uint32, bool) {
	at := r.at
	inst, ok := r.next()
	if ok && inst.Op == x86asm.MOV && inst.Args[0] == x86asm.EAX {
		if m, isMem := inst.Args[1].(x86asm.Mem); isMem && m.Base == 0 && m.Index == 0 && m.Disp > 0 &&
			r.expect(op, x86asm.Mem{Base: x86asm.EAX}) {
			return uint32(m.Disp), true //nolint:gosec // G115: an absolute 32-bit address
		}
	}
	r.at = at
	return 0, false
}

// absolute is the address of a memory operand with no register.
func absolute(a x86asm.Arg) (uint32, bool) {
	m, ok := a.(x86asm.Mem)
	if !ok || m.Base != 0 || m.Index != 0 || m.Disp <= 0 {
		return 0, false
	}
	return uint32(m.Disp), true //nolint:gosec // G115: an absolute 32-bit address
}

// ReadPlainDtor decodes code, the whole function at va. The reason is "" when code has one of the two layouts above, and
// otherwise says in a few words why not.
func ReadPlainDtor(code []byte, va uint32) (PlainDtor, string) {
	var d PlainDtor
	r := &borlandReader{code: code, va: va}
	if !r.expect(x86asm.PUSH, x86asm.EBP) || !r.expect(x86asm.MOV, x86asm.EBP, x86asm.ESP) {
		return d, "no ebp frame"
	}
	d.Counter, d.Written = r.count(x86asm.DEC)
	if inst, ok := r.next(); !ok || inst.Op != x86asm.CMP || !sameArg(inst.Args[0], frame(8)) || inst.Args[1] != x86asm.Imm(0) {
		return d, "no null test of this"
	}
	done, ok := r.target(x86asm.JE)
	if !ok {
		return d, "no branch past the body"
	}
	if !d.Written {
		n := 0
		for {
			c, ok := r.count(x86asm.DEC)
			if !ok {
				break
			}
			d.Counter = c
			n++
		}
		if n == 0 {
			return d, "no count of live objects"
		}
		d.EmptyBases = n - 1
	}
	for {
		inst, ok := r.peek()
		if !ok {
			return d, "the body does not end in the flag test"
		}
		if inst.Op == x86asm.TEST && sameArg(inst.Args[0], frame(12)) && inst.Args[1] == x86asm.Imm(1) {
			break
		}
		if d.Written {
			s, ok := r.statement(d.Counter)
			if !ok {
				return d, "a statement that is not read"
			}
			d.Body = append(d.Body, s)
		} else if !r.destroy(&d) {
			return d, "a member or base that is not read"
		}
	}
	r.next()
	if skip, ok := r.target(x86asm.JE); !ok || skip != done {
		return d, "the flag test branches elsewhere"
	}
	if !r.expect(x86asm.PUSH, frame(8)) {
		return d, "this is not passed to the release"
	}
	if d.Release, ok = r.target(x86asm.CALL); !ok {
		return d, "no release call"
	}
	if !r.expect(x86asm.POP, x86asm.ECX) || done != va+uint32(r.at) || //nolint:gosec // G115: an offset inside the function
		!r.expect(x86asm.POP, x86asm.EBP) || !r.expect(x86asm.RET) || r.at != len(code) {
		return d, "no plain return at the end"
	}
	return d, ""
}

// destroy reads the destruction of one member (flags 2) or of the base (flags 0, the last).
func (r *borlandReader) destroy(d *PlainDtor) bool {
	inst, ok := r.next()
	if !ok || inst.Op != x86asm.PUSH || d.Base != 0 {
		return false
	}
	flags, ok := inst.Args[0].(x86asm.Imm)
	if !ok || (flags != 0 && flags != 2) {
		return false
	}
	var offset int64
	if flags == 0 {
		if !r.expect(x86asm.PUSH, frame(8)) {
			return false
		}
	} else {
		if !r.expect(x86asm.MOV, x86asm.EAX, frame(8)) {
			return false
		}
		if next, ok := r.peek(); ok && next.Op == x86asm.ADD {
			imm, isImm := next.Args[1].(x86asm.Imm)
			if next.Args[0] != x86asm.EAX || !isImm || imm <= 0 {
				return false
			}
			offset = int64(imm)
			r.next()
		}
		if !r.expect(x86asm.PUSH, x86asm.EAX) {
			return false
		}
	}
	to, ok := r.target(x86asm.CALL)
	if !ok || !r.expect(x86asm.ADD, x86asm.ESP, x86asm.Imm(8)) {
		return false
	}
	if flags == 0 {
		d.Base = to
	} else {
		d.Members = append(d.Members, DtorMember{Offset: offset, Dtor: to})
	}
	return true
}

// statement reads one statement of a written destructor.
func (r *borlandReader) statement(counter uint32) (DtorStatement, bool) {
	var s DtorStatement
	if c, ok := r.count(x86asm.INC); ok { // delete of an object with a destructor
		if c != counter || !r.expect(x86asm.PUSH, x86asm.Imm(3)) {
			return s, false
		}
		inst, ok := r.next()
		if !ok || inst.Op != x86asm.PUSH {
			return s, false
		}
		if s.Global, ok = absolute(inst.Args[0]); !ok {
			return s, false
		}
		if s.Dtor, ok = r.target(x86asm.CALL); !ok || !r.expect(x86asm.ADD, x86asm.ESP, x86asm.Imm(8)) {
			return s, false
		}
		s.Cleared = r.clear(s.Global)
		return s, true
	}
	inst, ok := r.next()
	if !ok {
		return s, false
	}
	switch inst.Op {
	case x86asm.CALL:
		rel, ok := inst.Args[0].(x86asm.Rel)
		s.Call = r.va + uint32(r.at) + uint32(int32(rel)) //nolint:gosec // G115: a 32-bit displacement
		return s, ok
	case x86asm.PUSH: // delete of plain memory
		if s.Global, ok = absolute(inst.Args[0]); !ok {
			return s, false
		}
		if _, ok = r.target(x86asm.CALL); !ok || !r.expect(x86asm.POP, x86asm.ECX) {
			return s, false
		}
		s.Cleared = r.clear(s.Global)
		return s, true
	case x86asm.CMP: // if (p) { delete p; p = 0; }
		if s.Global, ok = absolute(inst.Args[0]); !ok || inst.Args[1] != x86asm.Imm(0) {
			return s, false
		}
		end, ok := r.target(x86asm.JE)
		if !ok {
			return s, false
		}
		in, ok := r.statement(counter)
		if !ok || in.Global != s.Global || in.Dtor != 0 || !in.Cleared || in.Tested ||
			end != r.va+uint32(r.at) { //nolint:gosec // G115: an offset inside the function
			return s, false
		}
		in.Tested = true
		return in, true
	}
	return s, false
}

// clear reads "xor eax,eax; mov [global],eax" when it is next.
func (r *borlandReader) clear(global uint32) bool {
	at := r.at
	if r.expect(x86asm.XOR, x86asm.EAX, x86asm.EAX) {
		if inst, ok := r.next(); ok && inst.Op == x86asm.MOV && inst.Args[1] == x86asm.EAX {
			if a, ok := absolute(inst.Args[0]); ok && a == global {
				return true
			}
		}
	}
	r.at = at
	return false
}

// PlainDtorCandidate is the class of a PlainDtor at one address under one switch set.
type PlainDtorCandidate struct {
	Dtor        PlainDtor
	Address     uint32
	Form, Flags string
}

// PlainDtorCandidates returns one candidate per switch set.
func PlainDtorCandidates(d PlainDtor, va uint32, sets []string) []PlainDtorCandidate {
	form := "destructor the compiler writes"
	if d.Written {
		form = "destructor"
	}
	out := make([]PlainDtorCandidate, 0, len(sets))
	for _, flags := range sets {
		out = append(out, PlainDtorCandidate{Dtor: d, Address: va, Form: form, Flags: flags})
	}
	return out
}

func dtorName(class string) string { return "@" + class + "@$bdtr$qv" }

// Symbol is the name of the destructor in the compiled object.
func (c PlainDtorCandidate) Symbol() string { return dtorName(fmt.Sprintf("C_%08x", c.Address)) }

// Symbols are the names the object uses that no address spells.
func (c PlainDtorCandidate) Symbols() map[string]uint32 {
	d := c.Dtor
	out := map[string]uint32{"__DestructorCountPtr": d.Counter, "@$bdele$qpv": d.Release}
	for _, s := range d.Body {
		if s.Dtor != 0 {
			out[dtorName(fmt.Sprintf("D_%08x", s.Dtor))] = s.Dtor
		}
	}
	for _, m := range d.Members {
		out[dtorName(fmt.Sprintf("M_%08x", m.Dtor))] = m.Dtor
	}
	if d.Base != 0 {
		out[dtorName(fmt.Sprintf("B_%08x", d.Base))] = d.Base
	}
	return out
}

// Render writes the candidate as the source of the function at address, size bytes long. A destructor the compiler writes
// has no line of its own in the source, so a "// symbol=" line names it.
func (c PlainDtorCandidate) Render(address uint32, size int) string {
	d := c.Dtor
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", address, c.Flags, size)
	if !d.Written {
		fmt.Fprintf(&b, "// symbol=%s\n", c.Symbol())
	}
	b.WriteString("\n")
	declared := map[string]bool{}
	declare := func(line string) {
		if !declared[line] {
			declared[line] = true
			b.WriteString(line)
		}
	}
	class := fmt.Sprintf("C_%08x", c.Address)
	if d.Written {
		for _, s := range d.Body {
			switch {
			case s.Call != 0:
				declare(fmt.Sprintf("extern void fn_%08x();\n", s.Call))
			case s.Dtor != 0:
				declare(fmt.Sprintf("struct D_%08x {\n    ~D_%08x();\n};\n", s.Dtor, s.Dtor))
				declare(fmt.Sprintf("extern D_%08x* g_%08x;\n", s.Dtor, s.Global))
			default:
				declare(fmt.Sprintf("extern char* g_%08x;\n", s.Global))
			}
		}
		fmt.Fprintf(&b, "struct %s {\n    ~%s();\n};\n\n%s::~%s()\n{\n", class, class, class, class)
		for _, s := range d.Body {
			switch {
			case s.Call != 0:
				fmt.Fprintf(&b, "    fn_%08x();\n", s.Call)
			case s.Tested:
				fmt.Fprintf(&b, "    if (g_%08x) {\n        delete g_%08x;\n        g_%08x = 0;\n    }\n", s.Global, s.Global, s.Global)
			default:
				fmt.Fprintf(&b, "    delete g_%08x;\n", s.Global)
				if s.Cleared {
					fmt.Fprintf(&b, "    g_%08x = 0;\n", s.Global)
				}
			}
		}
		b.WriteString("}\n")
		return b.String()
	}
	var bases []string
	for i := range d.EmptyBases {
		name, parent := fmt.Sprintf("E%d_%08x", i, c.Address), ""
		if i > 0 {
			parent = " : " + bases[0]
		}
		fmt.Fprintf(&b, "struct %s%s {\n    ~%s() {}\n};\n", name, parent, name)
		bases = []string{name}
	}
	if d.Base != 0 {
		declare(fmt.Sprintf("struct B_%08x {\n    ~B_%08x();\n};\n", d.Base, d.Base))
		bases = append([]string{fmt.Sprintf("B_%08x", d.Base)}, bases...)
	}
	for _, m := range d.Members {
		declare(fmt.Sprintf("struct M_%08x {\n    ~M_%08x();\n};\n", m.Dtor, m.Dtor))
	}
	fmt.Fprintf(&b, "struct %s", class)
	if len(bases) > 0 {
		b.WriteString(" : " + strings.Join(bases, ", "))
	}
	b.WriteString(" {\n")
	at := int64(0)
	for i := len(d.Members) - 1; i >= 0; i-- { // members are destroyed last first
		m := d.Members[i]
		if m.Offset > at {
			fmt.Fprintf(&b, "    char pad_%x[0x%x];\n", at, m.Offset-at)
		}
		fmt.Fprintf(&b, "    M_%08x m_%x;\n", m.Dtor, m.Offset)
		at = m.Offset + 1 // a member of a class with no members of its own takes one byte
	}
	fmt.Fprintf(&b, "};\nextern %s* g_owned;\n\nvoid use() // the delete makes the compiler write the destructor\n{\n    delete g_owned;\n}\n", class)
	return b.String()
}
