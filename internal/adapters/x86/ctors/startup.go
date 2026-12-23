package ctors

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Startup is a Borland C++ start-up function that constructs one static object of a class with a destructor: an
// exception frame (the class has a destructor), the constructor called on the object, and the frame closed.
//
//	push ebp; mov ebp,esp; add esp,-20h; mov eax,table; call __InitExceptBlock; mov word [ebp-10h],state
//	push object; call ctor; pop ecx; mov eax,[ebp-20h]; mov fs:[0],eax; mov esp,ebp; pop ebp; ret
//
// The class comes from the target: the table's header starts with a pointer to the class's type descriptor, which holds
// its size, its name and its destructor.
type Startup struct {
	// Table is the exception table, Object the static object, Ctor and Dtor its class's constructor and destructor, and
	// Descriptor the class's type descriptor.
	Table, Object, Ctor, Dtor, Descriptor uint32
	// Class is the class name the descriptor holds, and Size its size in bytes.
	Class string
	Size  uint32
	// Exit is the exit function right after the start-up function when there is one: the destructor called on the same
	// object with flags 2. The two are one file's, so its source holds both. 0 when the bytes there are not that.
	Exit uint32
}

// Header is one more function a candidate's source holds, with its own header line.
type Header struct {
	Address uint32
	Size    int
}

// exitSize is the length of the exit function: push 2; push object; call dtor; add esp,8; ret.
const exitSize = 16

// ImageReader reads bytes of the target at a virtual address.
type ImageReader interface {
	ReadAt(va uint32, n int) ([]byte, error)
}

// identifierRE is a C++ identifier: a class name a source can spell.
var identifierRE = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

// Offsets inside a Borland type descriptor of a class.
const (
	descriptorNameOffset = 6    // a 16-bit offset of the name from the descriptor's start
	descriptorDtor       = 0x28 // the destructor's address
	maxClassName         = 64
)

// ReadStartup decodes code, the whole function at va, and looks the class up in img. The reason is "" when code is a
// start-up function of the shape above whose class the target names, and otherwise says in a few words why not.
func ReadStartup(code []byte, va uint32, img ImageReader) (Startup, string) {
	var s Startup
	r := &borlandReader{code: code, va: va}
	if !r.expect(x86asm.PUSH, x86asm.EBP) || !r.expect(x86asm.MOV, x86asm.EBP, x86asm.ESP) ||
		!r.expect(x86asm.ADD, x86asm.ESP, x86asm.Imm(-0x20)) {
		return Startup{}, "no exception frame"
	}
	inst, ok := r.next()
	if !ok || inst.Op != x86asm.MOV || inst.Args[0] != x86asm.EAX {
		return Startup{}, "no exception table"
	}
	table, isImm := inst.Args[1].(x86asm.Imm)
	if !isImm {
		return Startup{}, "no exception table"
	}
	s.Table = uint32(table) //nolint:gosec // G115: a 32-bit address
	if _, ok := r.target(x86asm.CALL); !ok {
		return Startup{}, "the frame is not opened"
	}
	if inst, ok = r.next(); !ok || inst.Op != x86asm.MOV || inst.MemBytes != 2 || !sameArg(inst.Args[0], frame(-0x10)) {
		return Startup{}, "no exception state"
	}
	if inst, ok = r.next(); !ok || inst.Op != x86asm.PUSH {
		return Startup{}, "the object is not passed"
	}
	object, isImm := inst.Args[0].(x86asm.Imm)
	if !isImm {
		return Startup{}, "the object is not passed"
	}
	s.Object = uint32(object) //nolint:gosec // G115: a 32-bit address
	if s.Ctor, ok = r.target(x86asm.CALL); !ok {
		return Startup{}, "no constructor call"
	}
	for _, step := range []func() bool{
		func() bool { return r.expect(x86asm.POP, x86asm.ECX) },
		func() bool { return r.expect(x86asm.MOV, x86asm.EAX, frame(-0x20)) },
		func() bool {
			inst, ok := r.next()
			m, isMem := inst.Args[0].(x86asm.Mem)
			return ok && inst.Op == x86asm.MOV && isMem && m.Segment == x86asm.FS && m.Base == 0 && m.Disp == 0 &&
				inst.Args[1] == x86asm.EAX
		},
		func() bool { return r.expect(x86asm.MOV, x86asm.ESP, x86asm.EBP) },
		func() bool { return r.expect(x86asm.POP, x86asm.EBP) },
		func() bool { return r.expect(x86asm.RET) },
	} {
		if !step() {
			return Startup{}, "the frame is not closed after the constructor"
		}
	}
	if r.at != len(code) {
		return Startup{}, "more after the return"
	}
	s, why := readClass(s, img)
	if why == "" {
		s.Exit = exitAfter(s, va+uint32(len(code)), img) //nolint:gosec // G115: a function's length
	}
	return s, why
}

// exitAfter returns at when the bytes there are the exit function of s's object, push 2; push object; call dtor;
// add esp,8; ret, and 0 otherwise.
func exitAfter(s Startup, at uint32, img ImageReader) uint32 {
	b, err := img.ReadAt(at, exitSize)
	if err != nil || b[0] != 0x6a || b[1] != 2 || b[2] != 0x68 || b[7] != 0xe8 || b[12] != 0x83 || b[13] != 0xc4 || b[14] != 8 ||
		b[15] != 0xc3 {
		return 0
	}
	callee := at + 12 + binary.LittleEndian.Uint32(b[8:])
	if binary.LittleEndian.Uint32(b[3:]) != s.Object || callee != s.Dtor {
		return 0
	}
	return at
}

// readClass fills in the class from the target: the type descriptor the table's header points to, its size, name and
// destructor.
func readClass(s Startup, img ImageReader) (Startup, string) {
	word := func(va uint32) (uint32, bool) {
		b, err := img.ReadAt(va, 4)
		if err != nil {
			return 0, false
		}
		return binary.LittleEndian.Uint32(b), true
	}
	var ok bool
	if s.Descriptor, ok = word(s.Table - 0x10); !ok {
		return Startup{}, "the table's header is not in the target"
	}
	head, err := img.ReadAt(s.Descriptor, descriptorDtor+4)
	if err != nil {
		return Startup{}, "the type descriptor is not in the target"
	}
	s.Size = binary.LittleEndian.Uint32(head)
	s.Dtor = binary.LittleEndian.Uint32(head[descriptorDtor:])
	at := s.Descriptor + uint32(binary.LittleEndian.Uint16(head[descriptorNameOffset:]))
	var name []byte
	for i := uint32(0); i <= maxClassName; i++ {
		b, err := img.ReadAt(at+i, 1)
		if err != nil {
			return Startup{}, "the class name is not in the target"
		}
		if b[0] == 0 {
			break
		}
		name = append(name, b[0])
	}
	if !identifierRE.Match(name) || len(name) > maxClassName || s.Size == 0 {
		return Startup{}, "the type descriptor names no class a source can spell"
	}
	s.Class = string(name)
	return s, ""
}

// StartupCandidate is one source form of a start-up function under one switch set, with the names its object will use
// and the addresses the target gives them.
type StartupCandidate struct {
	Startup Startup
	// Form names the way the function is written; Flags is the switch set.
	Form, Flags string
	// Symbols are the class's constructor, destructor and type descriptor, as Borland C++ spells them.
	Symbols map[string]uint32
	// Extra is the exit function, when the source holds it too.
	Extra []Header
}

// StartupCandidates returns one candidate per switch set: the class with its constructor and destructor declared, and
// the static object defined.
func StartupCandidates(s Startup, sets []string) []StartupCandidate {
	syms := map[string]uint32{
		"@" + s.Class + "@$bctr$qv":                     s.Ctor,
		"@" + s.Class + "@$bdtr$qv":                     s.Dtor,
		fmt.Sprintf("@$xt$%d%s", len(s.Class), s.Class): s.Descriptor,
	}
	// With an exit function after it, the source that holds both comes first, then the same source without it: a project
	// may hold the exit function in a file of its own already, and a driver then takes the second.
	forms := [][]Header{nil}
	if s.Exit != 0 {
		forms = [][]Header{{{Address: s.Exit, Size: exitSize}}, nil}
	}
	// Forms outside, switch sets inside: every set is tried with both functions before any set with the start-up function
	// alone, which a set that does not reproduce the exit function would otherwise win.
	out := make([]StartupCandidate, 0, len(sets)*len(forms))
	for _, extra := range forms {
		for _, flags := range sets {
			out = append(out, StartupCandidate{Startup: s, Form: "static object of a class with a destructor", Flags: flags,
				Symbols: syms, Extra: extra})
		}
	}
	return out
}

// Render writes the candidate as the source of the function at address, size bytes long.
func (c StartupCandidate) Render(address uint32, size int) string {
	s := c.Startup
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", address, c.Flags, size)
	for _, h := range c.Extra {
		fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", h.Address, c.Flags, h.Size)
	}
	fmt.Fprintf(&b, "\nstruct %s {\n    %s();\n    ~%s();\n", s.Class, s.Class, s.Class)
	if s.Size > 1 {
		fmt.Fprintf(&b, "    char d[%d];\n", s.Size)
	}
	fmt.Fprintf(&b, "};\n\n%s g_%08x;\n", s.Class, s.Object)
	return b.String()
}
