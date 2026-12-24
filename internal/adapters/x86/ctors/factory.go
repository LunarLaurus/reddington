package ctors

import (
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Factory is a Visual C++ function that is one new-expression, `return new T;`, with the exception frame the compiler gives
// it because T has a constructor: the frame is pushed, the memory is allocated, the constructor runs on it unless the
// allocation failed, and the frame is closed.
//
//	push -1; push handler; mov eax,fs:[0]; push eax; mov fs:[0],esp; push ecx; ...; push size; call new; add esp,4; ...;
//	mov ecx,eax; call ctor; ...; mov fs:[0],ecx; add esp,10h; ret
//
// Three things the source needs are not in the function: the delete the frame's unwind funclet calls (which tells whether the
// delete pops its argument), and the library's frame handler the exception handler jumps to. Both are read from the target,
// by following the handler to its table and the table to the funclet.
type Factory struct {
	// New is the allocation function, Size the size it is asked for and Ctor the constructor called on the memory.
	New, Ctor uint32
	Size      int
	// Handler is the exception handler the function pushes; Frame the run-time library's frame handler it jumps to.
	Handler, Frame uint32
	// Delete is what the unwind funclet calls, and DeletePops says the funclet does not clean the call up, so the callee
	// pops its argument.
	Delete     uint32
	DeletePops bool
}

// maxFactoryInstructions bounds the function the reader decodes.
const maxFactoryInstructions = 48

// ReadFactory decodes code, the whole function at va, and follows its handler through the target. The reason is "" when code
// is a new-expression of the shape above whose delete the target names, and otherwise says in a few words why not.
func ReadFactory(code []byte, va uint32, img ImageReader) (Factory, string) {
	var f Factory
	var insts []x86asm.Inst
	var starts []int
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 || len(insts) >= maxFactoryInstructions {
			return Factory{}, "an instruction that does not decode, or a function that is too long"
		}
		insts, starts = append(insts, inst), append(starts, at)
		at += inst.Len
	}
	if len(insts) < 6 || !isPushImm(insts[0], 0xffffffff) || !isPushAny(insts[1]) || !isFrameLoad(insts[2]) ||
		insts[3].Op != x86asm.PUSH || insts[3].Args[0] != x86asm.EAX || !isFrameStore(insts[4]) {
		return Factory{}, "no exception frame"
	}
	h, _ := insts[1].Args[0].(x86asm.Imm)
	f.Handler = uint32(int32(h)) //nolint:gosec // G115: a 32-bit immediate
	calls := 0
	for i, inst := range insts[5:] {
		i += 5
		switch inst.Op {
		case x86asm.CALL:
			rel, ok := inst.Args[0].(x86asm.Rel)
			if !ok {
				return Factory{}, "an indirect call"
			}
			target := va + uint32(starts[i]+inst.Len) + uint32(int32(rel)) //nolint:gosec // G115: a 32-bit displacement
			calls++
			switch calls {
			case 1:
				size, ok := insts[i-1].Args[0].(x86asm.Imm)
				if insts[i-1].Op != x86asm.PUSH || !ok || size <= 0 || size > 0xffff {
					return Factory{}, "no size pushed for the allocation"
				}
				if i+1 >= len(insts) || insts[i+1].Op != x86asm.ADD || insts[i+1].Args[0] != x86asm.ESP {
					return Factory{}, "the allocation is not cleaned up by the caller"
				}
				f.New, f.Size = target, int(size)
			case 2:
				if insts[i-1].Op != x86asm.MOV || insts[i-1].Args[0] != x86asm.ECX {
					return Factory{}, "the constructor is not called on the memory"
				}
				f.Ctor = target
			default:
				return Factory{}, "a third call"
			}
		case x86asm.ADD, x86asm.MOV, x86asm.TEST, x86asm.CMP, x86asm.XOR, x86asm.PUSH, x86asm.POP, x86asm.RET:
		case x86asm.JE, x86asm.JNE:
		default:
			return Factory{}, "more than a new-expression: " + strings.ToLower(inst.Op.String())
		}
	}
	if calls != 2 {
		return Factory{}, "not an allocation and a constructor"
	}
	// The handler: mov eax, FuncInfo; jmp the library's frame handler.
	hb, err := img.ReadAt(f.Handler, 10)
	if err != nil || hb[0] != 0xb8 || hb[5] != 0xe9 {
		return Factory{}, "the target has no handler there"
	}
	info := binary.LittleEndian.Uint32(hb[1:])
	f.Frame = f.Handler + 10 + binary.LittleEndian.Uint32(hb[6:])
	// The FuncInfo: magic, one state, the unwind map, whose only entry names the funclet.
	fi, err := img.ReadAt(info, 12)
	if err != nil || binary.LittleEndian.Uint32(fi) < 0x19930520 || binary.LittleEndian.Uint32(fi) > 0x19930522 ||
		binary.LittleEndian.Uint32(fi[4:]) != 1 {
		return Factory{}, "the handler's table is not one state of unwinding"
	}
	entry, err := img.ReadAt(binary.LittleEndian.Uint32(fi[8:]), 8)
	if err != nil {
		return Factory{}, "the target has no unwind map there"
	}
	funclet, err := img.ReadAt(binary.LittleEndian.Uint32(entry[4:]), 10)
	if err != nil {
		return Factory{}, "the target has no funclet there"
	}
	// The funclet: mov eax,[ebp-N]; push eax; call delete; [pop ecx]; ret.
	at := binary.LittleEndian.Uint32(entry[4:])
	if funclet[0] != 0x8b || funclet[1] != 0x45 || funclet[3] != 0x50 || funclet[4] != 0xe8 {
		return Factory{}, "the funclet is not a delete of the allocation"
	}
	f.Delete = at + 9 + binary.LittleEndian.Uint32(funclet[5:])
	switch {
	case funclet[9] == 0xc3:
		f.DeletePops = true
	case funclet[9] == 0x59 && endsInRet(img, at+10):
	default:
		return Factory{}, "the funclet does more than delete"
	}
	return f, ""
}

// endsInRet reports whether the byte at va is ret.
func endsInRet(img ImageReader, va uint32) bool {
	b, err := img.ReadAt(va, 1)
	return err == nil && b[0] == 0xc3
}

func isPushImm(inst x86asm.Inst, v uint32) bool {
	imm, ok := inst.Args[0].(x86asm.Imm)
	return inst.Op == x86asm.PUSH && ok && uint32(int32(imm)) == v //nolint:gosec // G115: a 32-bit immediate
}

func isPushAny(inst x86asm.Inst) bool {
	_, ok := inst.Args[0].(x86asm.Imm)
	return inst.Op == x86asm.PUSH && ok
}

// isFrameLoad is mov eax, fs:[0]: the head of the exception list.
func isFrameLoad(inst x86asm.Inst) bool {
	m, ok := inst.Args[1].(x86asm.Mem)
	return inst.Op == x86asm.MOV && inst.Args[0] == x86asm.EAX && ok && m.Segment == x86asm.FS && m.Base == 0 && m.Disp == 0
}

// isFrameStore is mov fs:[0], esp: the new head of the exception list.
func isFrameStore(inst x86asm.Inst) bool {
	m, ok := inst.Args[0].(x86asm.Mem)
	return inst.Op == x86asm.MOV && ok && m.Segment == x86asm.FS && m.Base == 0 && m.Disp == 0 && inst.Args[1] == x86asm.ESP
}

// FactoryCandidate is the one source form of a Factory under one switch set.
type FactoryCandidate struct {
	Factory Factory
	// Form names the way the function is written; Flags is the switch set with the exception switch added.
	Form, Flags string
	// Symbols are the names the object uses that no address spells, with the addresses the target gives them: the library's
	// frame handler, which the compiler's handler jumps to.
	Symbols map[string]uint32
}

// exceptionSwitch is the Visual C++ switch that gives a function an exception frame.
const exceptionSwitch = "/GX"

// hasSwitch reports whether the space-separated set holds the switch as one of its words.
func hasSwitch(set, sw string) bool {
	for _, word := range strings.Fields(set) {
		if word == sw {
			return true
		}
	}
	return false
}

// FactoryCandidates lists the forms for f, each under every switch set with the exception switch added when the set lacks it;
// two sets that come to the same switches give one candidate.
func FactoryCandidates(f Factory, sets []string) []FactoryCandidate {
	var out []FactoryCandidate
	seen := map[string]bool{}
	for _, set := range sets {
		flags := set
		if !hasSwitch(set, exceptionSwitch) {
			flags += " " + exceptionSwitch
		}
		if seen[flags] {
			continue // /O2 and /O2 /GX are one set once the switch is added
		}
		seen[flags] = true
		out = append(out, FactoryCandidate{Factory: f, Form: "new expression", Flags: flags,
			Symbols: map[string]uint32{"___CxxFrameHandler": f.Frame}})
	}
	return out
}

// Render writes the candidate as the source of the function at address, size bytes long. The class is named after its
// constructor's address, its allocation function and its delete are members of base classes named after theirs, so the gate
// checks every address the compiler's names spell.
func (c FactoryCandidate) Render(address uint32, size int) string {
	f := c.Factory
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", address, c.Flags, size)
	// One chain of bases, not two: a class with two empty bases is larger than its data, and the allocation asks for its size.
	conv := ""
	if f.DeletePops {
		conv = "__stdcall "
	}
	base := f.New
	fmt.Fprintf(&b, "struct fn_%08x\n{\n    void* operator new(unsigned int);\n", f.New)
	if f.Delete == f.New {
		fmt.Fprintf(&b, "    void %soperator delete(void*);\n};\n\n", conv)
	} else {
		fmt.Fprintf(&b, "};\n\nstruct fn_%08x : fn_%08x\n{\n    void %soperator delete(void*);\n};\n\n", f.Delete, f.New, conv)
		base = f.Delete
	}
	fmt.Fprintf(&b, "struct fn_%08x : fn_%08x\n{\n    fn_%08x();\n    char pad[%d];\n};\n\n", f.Ctor, base, f.Ctor, f.Size)
	fmt.Fprintf(&b, "fn_%08x* fn_%08x()\n{\n    return new fn_%08x;\n}\n", f.Ctor, address, f.Ctor)
	return b.String()
}
