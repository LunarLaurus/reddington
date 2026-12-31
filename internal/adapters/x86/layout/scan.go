// Package layout works out the layout of a C++ class from the machine code of its member functions: which bytes of the
// object each function reads and writes, how wide, and what the instruction says about their type. Scan reads one
// function; Merge puts the accesses of every function of a class into one layout and reports where they disagree;
// WriteHeader writes the layout as a C++ header.
//
// The reading under-reports on purpose. A register counts as the object pointer only where every path to the
// instruction agrees; anything the scan cannot follow (an indirect jump, a pointer that has been changed) is left out
// instead of guessed.
package layout

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Access is one read, write or address-of of the object, at one instruction.
type Access struct {
	// Offset is the byte offset from the object pointer.
	Offset uint32
	// Width is the size in bytes: 1, 2, 4, 8 or 10 (an 80-bit float); 0 when the access has no width (lea).
	Width int
	// Read and Write say which way the bytes moved; a read-modify-write instruction is both.
	Read, Write bool
	// Sign is "signed" or "unsigned" when movsx or movzx read the field, else "".
	Sign string
	// Float is "float", "double" or "long double" when an FPU load, store or arithmetic instruction used the field.
	Float string
	// FPUInt is true when fild or fist (or an fi-arithmetic instruction) used the field as an integer.
	FPUInt bool
	// Mask is the immediate of a test, and, or, or or on the field: a bit test or bit change. HasMask says it is set.
	Mask    uint32
	HasMask bool
	// Value is the constant stored, when a mov wrote an immediate. HasValue says it is set.
	Value    int64
	HasValue bool
	// Address is true for lea: the address of the bytes was taken, so a sub-object or an array lives here.
	Address bool
	// Indexed is true when the access has an index register: an array element or a table. Width is not meaningful.
	Indexed bool
	// Site is the virtual address of the instruction.
	Site uint32
}

// Result is what one function says about its object.
type Result struct {
	// Accesses are the accesses of the object, in the order of the instructions.
	Accesses []Access
	// VirtualCalls are the vtable slot numbers the function calls through the object's first word, that is
	// call [ [this] + 4*N ].
	VirtualCalls []int
	// ThisCalls are the targets of direct calls made with the object pointer still in ecx.
	ThisCalls []uint32
	// ThisCallSites are the addresses of those call instructions, one for each entry of ThisCalls.
	ThisCallSites []uint32
	// Skipped says why part of the function was left out ("an indirect jump"); empty when all of it was followed.
	Skipped string
}

// register numbers: the order of the x86 encoding.
const (
	eax = iota
	ecx
	edx
	ebx
	esp
	ebp
	esi
	edi
	numRegs
)

// maxSlots bounds the stack slots followed as copies of the object pointer.
const maxSlots = 16

// state is what is known before an instruction: which registers and which frame slots hold the object pointer, and
// which registers hold its first word (the vtable pointer).
type state struct {
	this, vptr uint8
	slots      uint16
}

var top = state{this: 0xff, vptr: 0xff, slots: 0xffff}

func (s state) meet(o state) state {
	return state{s.this & o.this, s.vptr & o.vptr, s.slots & o.slots}
}

func regIndex(r x86asm.Reg) int {
	switch {
	case r >= x86asm.AL && r <= x86asm.BL:
		return int(r - x86asm.AL)
	case r >= x86asm.AH && r <= x86asm.BH:
		return int(r - x86asm.AH)
	case r >= x86asm.AX && r <= x86asm.DI:
		return int(r - x86asm.AX)
	case r >= x86asm.EAX && r <= x86asm.EDI:
		return int(r - x86asm.EAX)
	}
	return -1
}

func isReg32(r x86asm.Reg) bool { return r >= x86asm.EAX && r <= x86asm.EDI }

type decoded struct {
	inst x86asm.Inst
	at   int
	next int
}

// Scan reads code, the whole function at va, as a member function whose object pointer is in ecx on entry (the
// __thiscall convention). It follows the pointer through copies into other registers and through the frame, and returns
// every access of the object.
func Scan(code []byte, va uint32) Result {
	var res Result
	var insts []decoded
	index := map[int]int{} // offset in code -> index in insts
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			res.Skipped = "an instruction that does not decode"
			break
		}
		index[at] = len(insts)
		insts = append(insts, decoded{inst, at, at + inst.Len})
		at += inst.Len
	}
	if len(insts) == 0 {
		return res
	}
	slotOf := frameSlots(insts)
	in := make([]state, len(insts))
	for i := range in {
		in[i] = top
	}
	in[0] = state{this: 1 << ecx}
	visited := make([]bool, len(insts))
	visited[0] = true
	work := []int{0}
	queued := map[int]bool{0: true}
	push := func(target int, s state) {
		j, ok := index[target]
		if !ok {
			return
		}
		merged := in[j].meet(s)
		if visited[j] && merged == in[j] {
			return
		}
		in[j], visited[j] = merged, true
		if !queued[j] {
			queued[j] = true
			work = append(work, j)
		}
	}
	for len(work) > 0 {
		i := work[0]
		work = work[1:]
		queued[i] = false
		d := insts[i]
		out := transfer(d.inst, in[i], slotOf)
		switch {
		case d.inst.Op == x86asm.RET || d.inst.Op == x86asm.LRET || d.inst.Op == x86asm.IRET:
		case d.inst.Op == x86asm.JMP:
			if rel, ok := d.inst.Args[0].(x86asm.Rel); ok {
				push(d.next+int(rel), out)
			} else {
				res.Skipped = "an indirect jump"
			}
		case isConditionalBranch(d.inst.Op):
			if rel, ok := d.inst.Args[0].(x86asm.Rel); ok {
				push(d.next+int(rel), out)
			}
			push(d.next, out)
		default:
			push(d.next, out)
		}
	}
	for i, d := range insts {
		if !visited[i] {
			continue // not reached by any path the scan followed
		}
		site := va + uint32(d.at) //nolint:gosec // G115: an offset inside a function
		res.record(d.inst, in[i], site, slotOf)
	}
	return res
}

// hasFrame reports whether the function starts with the frame prologue, push ebp and mov ebp,esp. Visual C++ with /Oy,
// which /O1 and /O2 imply, omits the frame and uses ebp as a register like any other, so [ebp+disp] is a slot of the
// frame only after the prologue.
func hasFrame(insts []decoded) bool {
	if len(insts) < 2 || insts[0].inst.Op != x86asm.PUSH || insts[1].inst.Op != x86asm.MOV {
		return false
	}
	push, ok := insts[0].inst.Args[0].(x86asm.Reg)
	dst, dstOK := insts[1].inst.Args[0].(x86asm.Reg)
	src, srcOK := insts[1].inst.Args[1].(x86asm.Reg)
	return ok && dstOK && srcOK && push == x86asm.EBP && dst == x86asm.EBP && src == x86asm.ESP
}

// frameSlots numbers the [ebp+disp] slots a register is stored to with mov, up to maxSlots, in a function that has a
// frame; a function without one has none.
func frameSlots(insts []decoded) map[int64]int {
	slots := map[int64]int{}
	if !hasFrame(insts) {
		return slots
	}
	for _, d := range insts {
		if d.inst.Op != x86asm.MOV {
			continue
		}
		m, ok := d.inst.Args[0].(x86asm.Mem)
		if !ok || m.Base != x86asm.EBP || m.Index != 0 || d.inst.MemBytes != 4 {
			continue
		}
		if _, isReg := d.inst.Args[1].(x86asm.Reg); !isReg {
			continue
		}
		if _, seen := slots[m.Disp]; !seen && len(slots) < maxSlots {
			slots[m.Disp] = len(slots)
		}
	}
	return slots
}

func isConditionalBranch(op x86asm.Op) bool {
	switch op {
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE, x86asm.JE, x86asm.JNE, x86asm.JG, x86asm.JGE, x86asm.JL,
		x86asm.JLE, x86asm.JO, x86asm.JNO, x86asm.JP, x86asm.JNP, x86asm.JS, x86asm.JNS, x86asm.JCXZ, x86asm.JECXZ,
		x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE:
		return true
	}
	return false
}

// noDestination lists the operations whose first operand is read and not written.
func noDestination(op x86asm.Op) bool {
	switch op {
	case x86asm.CMP, x86asm.TEST, x86asm.PUSH, x86asm.BT, x86asm.NOP, x86asm.CALL, x86asm.JMP, x86asm.RET:
		return true
	}
	return isConditionalBranch(op) || strings.HasPrefix(op.String(), "F")
}

// stringOps use and change esi, edi and ecx.
func stringOp(op x86asm.Op) bool {
	switch op {
	case x86asm.MOVSB, x86asm.MOVSW, x86asm.MOVSD, x86asm.STOSB, x86asm.STOSW, x86asm.STOSD, x86asm.LODSB,
		x86asm.LODSW, x86asm.LODSD, x86asm.SCASB, x86asm.SCASW, x86asm.SCASD, x86asm.CMPSB, x86asm.CMPSW, x86asm.CMPSD,
		x86asm.INSB, x86asm.INSW, x86asm.INSD, x86asm.OUTSB, x86asm.OUTSW, x86asm.OUTSD:
		return true
	}
	return false
}

// transfer is the state after inst, given the state before it.
func transfer(inst x86asm.Inst, s state, slotOf map[int64]int) state {
	kill := func(r int) {
		if r >= 0 {
			s.this &^= 1 << r
			s.vptr &^= 1 << r
		}
		if r == ebp {
			s.slots = 0 // a changed ebp no longer points at the frame the slots were stored in
		}
	}
	switch inst.Op {
	case x86asm.CALL:
		kill(eax)
		kill(ecx)
		kill(edx)
		return s
	case x86asm.PUSHA, x86asm.POPA:
		return state{}
	case x86asm.MUL, x86asm.DIV, x86asm.IDIV, x86asm.CDQ, x86asm.CWDE, x86asm.CBW, x86asm.CWD, x86asm.CPUID,
		x86asm.RDTSC, x86asm.XLATB, x86asm.LAHF, x86asm.SAHF:
		kill(eax)
		kill(edx)
		return s
	case x86asm.IMUL:
		if inst.Args[1] == nil {
			kill(eax)
			kill(edx)
			return s
		}
	}
	if stringOp(inst.Op) {
		kill(eax)
		kill(ecx)
		kill(esi)
		kill(edi)
		return s
	}
	if inst.Op == x86asm.MOV && inst.Args[1] != nil {
		switch dst := inst.Args[0].(type) {
		case x86asm.Reg:
			if !isReg32(dst) {
				kill(regIndex(dst))
				return s
			}
			r := regIndex(dst)
			switch src := inst.Args[1].(type) {
			case x86asm.Reg:
				if isReg32(src) {
					sr := regIndex(src)
					bit := uint8(1) << r
					s.this = s.this&^bit | s.this>>sr&1<<r
					s.vptr = s.vptr&^bit | s.vptr>>sr&1<<r
					if r == ebp {
						s.slots = 0
					}
					return s
				}
			case x86asm.Mem:
				kill(r)
				if src.Index == 0 && src.Segment == 0 {
					if src.Base == x86asm.EBP {
						if k, ok := slotOf[src.Disp]; ok && s.slots>>k&1 == 1 && inst.MemBytes == 4 {
							s.this |= 1 << r
						}
					} else if b := regIndex(src.Base); isReg32(src.Base) && b >= 0 && s.this>>b&1 == 1 &&
						src.Disp == 0 && inst.MemBytes == 4 {
						s.vptr |= 1 << r
					}
				}
				return s
			}
			kill(r)
			return s
		case x86asm.Mem:
			if dst.Base == x86asm.EBP && dst.Index == 0 {
				if k, ok := slotOf[dst.Disp]; ok && inst.MemBytes == 4 {
					bit := uint16(1) << k
					if src, isReg := inst.Args[1].(x86asm.Reg); isReg && isReg32(src) && s.this>>regIndex(src)&1 == 1 {
						s.slots |= bit
					} else {
						s.slots &^= bit
					}
				}
			}
			return s
		}
	}
	if inst.Op == x86asm.XCHG {
		for _, a := range inst.Args {
			if r, ok := a.(x86asm.Reg); ok {
				kill(regIndex(r))
			}
		}
		return s
	}
	if inst.Op == x86asm.FNSTSW {
		kill(eax)
		return s
	}
	if !noDestination(inst.Op) && inst.Args[0] != nil {
		if r, ok := inst.Args[0].(x86asm.Reg); ok {
			kill(regIndex(r))
		}
		if m, ok := inst.Args[0].(x86asm.Mem); ok && m.Base == x86asm.EBP && m.Index == 0 {
			if k, ok := slotOf[m.Disp]; ok {
				s.slots &^= 1 << k
			}
		}
	}
	return s
}

// record adds the accesses of inst, given the state before it.
func (res *Result) record(inst x86asm.Inst, s state, site uint32, slotOf map[int64]int) {
	if inst.Op == x86asm.CALL {
		switch target := inst.Args[0].(type) {
		case x86asm.Rel:
			if s.this>>ecx&1 == 1 {
				next := site + uint32(inst.Len)                            //nolint:gosec // G115: a small length
				res.ThisCalls = append(res.ThisCalls, next+uint32(target)) //nolint:gosec // G115: wraps by design
				res.ThisCallSites = append(res.ThisCallSites, site)
			}
		case x86asm.Mem:
			b := regIndex(target.Base)
			if isReg32(target.Base) && b >= 0 && s.vptr>>b&1 == 1 && target.Index == 0 && target.Disp >= 0 &&
				target.Disp%4 == 0 {
				res.VirtualCalls = append(res.VirtualCalls, int(target.Disp/4))
			}
		}
		return
	}
	for ai, a := range inst.Args {
		m, ok := a.(x86asm.Mem)
		if !ok || m.Segment != 0 {
			continue
		}
		b := regIndex(m.Base)
		if m.Base == 0 || !isReg32(m.Base) || b < 0 || s.this>>b&1 == 0 {
			continue
		}
		if m.Disp < 0 {
			continue
		}
		offset := uint32(m.Disp) //nolint:gosec // G115: checked not negative
		acc := Access{Offset: offset, Width: inst.MemBytes, Site: site}
		if m.Index != 0 {
			acc.Indexed, acc.Width = true, 0
			res.Accesses = append(res.Accesses, acc)
			continue
		}
		switch {
		case inst.Op == x86asm.LEA:
			acc.Address, acc.Width = true, 0
		case ai == 0:
			acc.Read, acc.Write = destinationUse(inst.Op)
		default:
			acc.Read = true
		}
		describe(&acc, inst, ai)
		res.Accesses = append(res.Accesses, acc)
	}
}

// destinationUse says whether an instruction with a memory first operand reads it, writes it, or both.
func destinationUse(op x86asm.Op) (read, write bool) {
	name := op.String()
	switch {
	case op == x86asm.MOV, strings.HasPrefix(name, "SET"), name == "FST", name == "FSTP", name == "FIST",
		name == "FISTP", name == "FISTTP", name == "FNSTCW", name == "FNSTSW", name == "FNSTENV":
		return false, true
	case op == x86asm.CMP, op == x86asm.TEST, op == x86asm.BT, op == x86asm.PUSH, op == x86asm.FLD, op == x86asm.FILD,
		op == x86asm.JMP, op == x86asm.CALL, op == x86asm.FLDCW, strings.HasPrefix(name, "FCOM"),
		strings.HasPrefix(name, "FICOM"), op == x86asm.FADD, op == x86asm.FSUB, op == x86asm.FMUL, op == x86asm.FDIV,
		op == x86asm.FSUBR, op == x86asm.FDIVR, op == x86asm.FIADD, op == x86asm.FISUB, op == x86asm.FIMUL,
		op == x86asm.FIDIV:
		return true, false
	}
	return true, true
}

// describe fills the type facts the instruction gives about the bytes it touched.
func describe(acc *Access, inst x86asm.Inst, argIndex int) {
	name := inst.Op.String()
	switch {
	case inst.Op == x86asm.MOVSX:
		acc.Sign = "signed"
	case inst.Op == x86asm.MOVZX:
		acc.Sign = "unsigned"
	case strings.HasPrefix(name, "FI"):
		acc.FPUInt = true
	case strings.HasPrefix(name, "F") && name != "FNSTCW" && name != "FLDCW" && name != "FNSTSW" && name != "FNSTENV":
		switch inst.MemBytes {
		case 4:
			acc.Float = "float"
		case 8:
			acc.Float = "double"
		case 10:
			acc.Float = "long double"
		}
	}
	if argIndex == 0 && inst.Args[1] != nil {
		if imm, ok := inst.Args[1].(x86asm.Imm); ok {
			switch inst.Op {
			case x86asm.MOV:
				signed := int32(imm) //nolint:gosec // G115: a 32-bit immediate read as signed
				acc.Value, acc.HasValue = int64(signed), true
			case x86asm.TEST, x86asm.AND, x86asm.OR, x86asm.XOR:
				acc.Mask, acc.HasMask = maskOf(uint32(imm), acc.Width), true //nolint:gosec // G115: low bits
			}
		}
	}
}

// maskOf keeps the low width bytes of an immediate.
func maskOf(imm uint32, width int) uint32 {
	switch width {
	case 1:
		return imm & 0xff
	case 2:
		return imm & 0xffff
	}
	return imm
}

// String renders an access for a report.
func (a Access) String() string {
	kind := "r"
	switch {
	case a.Read && a.Write:
		kind = "rw"
	case a.Write:
		kind = "w"
	case a.Address:
		kind = "addr"
	}
	return fmt.Sprintf("+%#x %s%d", a.Offset, kind, a.Width)
}

// sortedKeys returns the keys of a map of offsets, ascending.
func sortedKeys[V any](m map[uint32]V) []uint32 {
	keys := make([]uint32, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i] < keys[j] })
	return keys
}
