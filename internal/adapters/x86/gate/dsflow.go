package gate

import (
	"encoding/binary"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/ne"
)

// A 16-bit function may load DS with another data segment (mov ax,SEG; mov ds,ax) and reach that segment's words
// without an override. dsSegments follows those loads through the function's own control flow, so a DS-relative access
// is checked against the segment DS holds there.
//
// The walk keeps two things per instruction: the program segment each general or segment register holds, and the
// words the function has pushed (so that a push ds ... pop ds, or push ds; pop ax; ... mov ds,ax, brings the same
// segment back). Whatever it cannot name it drops, and a name it has dropped is never guessed again: a DS-relative
// reference to a public fails on dsUnknown.

// dsUnknown is a value the analysis cannot name. A DS-relative reference to a public fails on it.
const dsUnknown = 0

// maxFrameWords bounds how many words the walk follows: past it, it forgets the stack.
const maxFrameWords = 1024

// flow is what the walk knows at one instruction.
type flow struct {
	// regs is the program segment each register holds; a register that is absent is unknown.
	regs map[x86asm.Reg]int
	// stack holds the segment of each word on top of the stack that the walk saw pushed, the top last; dsUnknown for a
	// word it cannot name. What lies below is unknown: the words of the caller, or those under a call that may pop its
	// arguments or a write to SP the walk cannot count. A pop from an empty list yields dsUnknown.
	stack []int
}

func (s *flow) clone() *flow {
	out := &flow{regs: make(map[x86asm.Reg]int, len(s.regs)), stack: append([]int(nil), s.stack...)}
	for r, v := range s.regs {
		out.regs[r] = v
	}
	return out
}

// join keeps what both states agree on and reports whether s changed.
func (s *flow) join(o *flow) bool {
	changed := false
	for r, v := range s.regs {
		if o.regs[r] != v {
			delete(s.regs, r)
			changed = true
		}
	}
	// The stacks are compared from the top: a pop takes the top word whatever lies below it, so the words both paths
	// hold there stay, and the deeper ones of the longer path are forgotten. The list only shrinks, so the walk ends.
	if n := len(o.stack); n < len(s.stack) {
		s.stack = s.stack[len(s.stack)-n:]
		changed = true
	}
	below := len(o.stack) - len(s.stack)
	for i, v := range s.stack {
		if v != dsUnknown && o.stack[below+i] != v {
			s.stack[i] = dsUnknown
			changed = true
		}
	}
	return changed
}

func (s *flow) set(r x86asm.Reg, v int) {
	if v == dsUnknown {
		delete(s.regs, r)
	} else {
		s.regs[r] = v
	}
}

func (s *flow) push(v int) {
	if len(s.stack) >= maxFrameWords {
		s.lose()
	}
	s.stack = append(s.stack, v)
}

func (s *flow) pop() int {
	if len(s.stack) == 0 {
		// A word below what the walk saw pushed.
		return dsUnknown
	}
	v := s.stack[len(s.stack)-1]
	s.stack = s.stack[:len(s.stack)-1]
	return v
}

// lose forgets every word on the stack: the walk no longer knows what lies where.
func (s *flow) lose() {
	s.stack = nil
}

// forgetGeneral drops what the general registers hold.
func (s *flow) forgetGeneral() {
	for _, r := range generalRegs {
		delete(s.regs, r)
	}
}

// generalRegs are the 16-bit registers other than SP, which the walk follows as the stack depth instead.
var generalRegs = []x86asm.Reg{x86asm.AX, x86asm.CX, x86asm.DX, x86asm.BX, x86asm.BP, x86asm.SI, x86asm.DI}

// reg16 is the 16-bit general register that r is, or is a half of.
func reg16(r x86asm.Reg) x86asm.Reg {
	switch {
	case r >= x86asm.AL && r <= x86asm.BL:
		return x86asm.AX + (r - x86asm.AL)
	case r >= x86asm.AH && r <= x86asm.BH:
		return x86asm.AX + (r - x86asm.AH)
	case r >= x86asm.EAX && r <= x86asm.EDI:
		return x86asm.AX + (r - x86asm.EAX)
	}
	return r
}

// isWordReg reports whether r is a whole 16-bit general or segment register.
func isWordReg(r x86asm.Reg) bool {
	if r >= x86asm.AX && r <= x86asm.DI {
		return true
	}
	switch r { //nolint:exhaustive // only the segment registers matter here
	case x86asm.ES, x86asm.CS, x86asm.SS, x86asm.DS:
		return true
	}
	return false
}

// dsSegments returns, for each instruction of the program's function, the segment DS holds when it runs: the automatic
// data segment on entry, the segment of a selector the loader writes after a load, or dsUnknown.
func (c *compare16) dsSegments(code []byte) map[int]int {
	insts := map[int]x86asm.Inst{}
	// dsRelative stops at the same undecodable byte, so no DS-relative field lies beyond the instructions kept here.
	for pc := 0; pc < len(code); {
		in, err := x86asm.Decode(code[pc:], 16)
		if err != nil || in.Len == 0 {
			break
		}
		insts[pc] = in
		pc += in.Len
	}
	entry := &flow{regs: map[x86asm.Reg]int{x86asm.DS: c.img.AutoData, x86asm.SS: c.img.AutoData}}
	states := map[int]*flow{0: entry}
	work := []int{0}
	for len(work) > 0 {
		pc := work[len(work)-1]
		work = work[:len(work)-1]
		in, ok := insts[pc]
		if !ok {
			continue
		}
		out := c.step(code, pc, in, states[pc].clone())
		for _, next := range successors(pc, in) {
			if have, seen := states[next]; !seen {
				states[next] = out.clone()
				work = append(work, next)
			} else if have.join(out) {
				work = append(work, next)
			}
		}
	}
	// Code the walk did not reach (the cases of a jump table) keeps DGROUP only when the function never changes DS.
	changesDS := false
	for _, in := range insts {
		switch in.Op { //nolint:exhaustive // only the instructions that can write DS matter here
		case x86asm.LDS:
			changesDS = true
		case x86asm.MOV, x86asm.POP:
			if in.Args[0] == x86asm.DS {
				changesDS = true
			}
		}
	}
	out := map[int]int{}
	for pc := range insts {
		switch s, ok := states[pc]; {
		case ok:
			out[pc] = s.regs[x86asm.DS]
		case changesDS:
			out[pc] = dsUnknown
		default:
			out[pc] = c.img.AutoData
		}
	}
	return out
}

// successors lists where control can go after the instruction at pc.
func successors(pc int, in x86asm.Inst) []int {
	next := pc + in.Len
	rel, isRel := in.Args[0].(x86asm.Rel)
	switch in.Op { //nolint:exhaustive // every other instruction falls through or branches by a relative target
	case x86asm.RET, x86asm.LRET, x86asm.IRET:
		return nil
	case x86asm.JMP, x86asm.LJMP:
		if isRel {
			return []int{next + int(rel)}
		}
		return nil
	case x86asm.CALL, x86asm.LCALL:
		return []int{next}
	}
	if isRel {
		return []int{next, next + int(rel)}
	}
	return []int{next}
}

// selectorAt is the program segment whose selector the loader writes at off of segment seg, or dsUnknown.
func (c *compare16) selectorAt(seg, off int) int {
	if seg < 1 || seg > len(c.img.Segments) {
		return dsUnknown
	}
	r, ok := c.img.Segments[seg-1].Relocs[uint16(off)] //nolint:gosec // G115: inside a 64 KiB segment
	if !ok || r.Source != ne.SourceSegment || r.Kind != ne.TargetInternal {
		return dsUnknown
	}
	return int(r.Segment)
}

// writesFirstOperand lists the instructions that write their first operand and nothing else the walk follows.
var writesFirstOperand = map[x86asm.Op]bool{
	x86asm.ADD: true, x86asm.ADC: true, x86asm.SUB: true, x86asm.SBB: true, x86asm.AND: true, x86asm.OR: true,
	x86asm.XOR: true, x86asm.INC: true, x86asm.DEC: true, x86asm.NEG: true, x86asm.NOT: true, x86asm.SHL: true,
	x86asm.SHR: true, x86asm.SAR: true, x86asm.ROL: true, x86asm.ROR: true, x86asm.RCL: true, x86asm.RCR: true,
	x86asm.LEA: true, x86asm.MOVZX: true, x86asm.MOVSX: true,
}

// step applies one instruction to the state.
func (c *compare16) step(code []byte, pc int, in x86asm.Inst, s *flow) *flow {
	dst, dstIsReg := in.Args[0].(x86asm.Reg)
	if dstIsReg && reg16(dst) == x86asm.SP && in.Op != x86asm.PUSH && in.Op != x86asm.POP && in.Op != x86asm.XCHG {
		c.stackPointerWrite(in, s)
		return s
	}
	switch in.Op { //nolint:exhaustive // every other instruction is handled by the conservative default below
	case x86asm.MOV:
		if dstIsReg {
			s.set(reg16(dst), c.movSource(code, pc, in, dst, s))
		}
	case x86asm.PUSH:
		if in.DataSize != 16 {
			s.lose()
			return s
		}
		v := dsUnknown
		if r, ok := in.Args[0].(x86asm.Reg); ok && isWordReg(r) {
			v = s.regs[r]
		}
		s.push(v)
	case x86asm.POP:
		if in.DataSize != 16 {
			s.lose()
		}
		v := s.pop()
		switch {
		case dstIsReg && reg16(dst) == x86asm.SP:
			s.lose()
		case dstIsReg:
			s.set(reg16(dst), v)
		}
	case x86asm.PUSHA:
		for range generalRegs {
			s.push(dsUnknown)
		}
		s.push(dsUnknown)
	case x86asm.POPA:
		for range len(generalRegs) + 1 {
			s.pop()
		}
		s.forgetGeneral()
	case x86asm.PUSHF:
		s.push(dsUnknown)
	case x86asm.POPF:
		s.pop()
	case x86asm.ENTER, x86asm.LEAVE:
		s.lose()
		s.forgetGeneral()
	case x86asm.CALL, x86asm.LCALL, x86asm.INT:
		// The callee keeps DS and SS and may change the rest, and it may pop the arguments the caller pushed.
		for r := range s.regs {
			if r != x86asm.DS && r != x86asm.SS {
				delete(s.regs, r)
			}
		}
		s.lose()
	case x86asm.LDS, x86asm.LES, x86asm.LSS, x86asm.LFS, x86asm.LGS:
		delete(s.regs, loadedSegment(in.Op))
		if dstIsReg {
			delete(s.regs, reg16(dst))
		}
	case x86asm.XCHG:
		for _, a := range in.Args {
			if r, ok := a.(x86asm.Reg); ok {
				delete(s.regs, reg16(r))
				if reg16(r) == x86asm.SP {
					s.lose()
				}
			}
		}
	case x86asm.CMP, x86asm.TEST, x86asm.NOP, x86asm.CLC, x86asm.CLD, x86asm.CLI, x86asm.CMC, x86asm.STC, x86asm.STD,
		x86asm.STI:
	default:
		switch {
		case strings.HasPrefix(in.Op.String(), "J"):
		case writesFirstOperand[in.Op]:
			if dstIsReg {
				delete(s.regs, reg16(dst))
			}
		default:
			// An instruction the walk does not model may write registers that are not among its operands (lodsw, cbw,
			// in, lahf, mul, loop), so no general register is trusted after it.
			s.forgetGeneral()
			if dstIsReg {
				delete(s.regs, reg16(dst))
			}
		}
	}
	return s
}

// loadedSegment is the segment register a far-pointer load writes.
func loadedSegment(op x86asm.Op) x86asm.Reg {
	switch op { //nolint:exhaustive // only the far-pointer loads reach here
	case x86asm.LDS:
		return x86asm.DS
	case x86asm.LES:
		return x86asm.ES
	case x86asm.LSS:
		return x86asm.SS
	case x86asm.LFS:
		return x86asm.FS
	}
	return x86asm.GS
}

// stackPointerWrite follows an instruction that writes SP: add sp,N and sub sp,N move the tracked stack, anything else
// loses the depth.
func (c *compare16) stackPointerWrite(in x86asm.Inst, s *flow) {
	imm, ok := in.Args[1].(x86asm.Imm)
	words := int(imm) / 2
	if !ok || imm < 0 || imm%2 != 0 || words > maxFrameWords {
		s.lose()
		return
	}
	switch in.Op { //nolint:exhaustive // any other write to SP loses the depth
	case x86asm.ADD:
		for range words {
			s.pop()
		}
	case x86asm.SUB:
		for range words {
			s.push(dsUnknown)
		}
	default:
		s.lose()
	}
}

// movSource is the segment a mov leaves in its destination register: a selector the loader writes into an immediate or
// a word of DGROUP, or another register's value.
func (c *compare16) movSource(code []byte, pc int, in x86asm.Inst, dst x86asm.Reg, s *flow) int {
	if !isWordReg(dst) {
		return dsUnknown
	}
	switch src := in.Args[1].(type) {
	case x86asm.Imm:
		// mov r16,imm16 (b8+r) keeps the immediate in the byte after the opcode; the long form (c7 c0+r) has the mod/rm byte
		// there, where the loader writes nothing.
		return c.selectorAt(c.seg, c.off+pc+1)
	case x86asm.Reg:
		return s.regs[src]
	case x86asm.Mem:
		// A word of DGROUP that holds a selector: an absolute address read through DS or SS while it holds DGROUP.
		base := x86asm.DS
		if src.Segment != 0 {
			base = src.Segment
		}
		if src.Base == 0 && src.Index == 0 && s.regs[base] == c.img.AutoData {
			at := pc + dispOffset(in)
			return c.selectorAt(c.img.AutoData, int(binary.LittleEndian.Uint16(code[at:])))
		}
	}
	return dsUnknown
}
