// Package draft writes a first C source for a function from its machine code.
//
// The draft is a start for the search of package spell, not a result: it says what the instructions do in plain C, with a
// type for every structure it can see and an invented name for everything. What the reader cannot say with certainty it
// says approximately, because a wrong draft costs a few compiles and nothing else: only the gate accepts a source.
package draft

import (
	"encoding/binary"
	"sort"

	"golang.org/x/arch/x86/x86asm"
)

// Option states something about the compiler of the program that its switches do not.
type Option func(*Program)

// StackThis says that the compiler passes a method's object on the stack, as Borland's do, so that no function takes one
// in ecx.
func StackThis() Option { return func(p *Program) { p.stackThis = true } }

// Known says how a function is called, as the project's own declaration of it has it.
type Known struct {
	Object bool // it is a method: its object arrives in ecx
	Stack  int  // arguments on the stack
	Pops   bool // it takes them off the stack itself
}

// Declared tells the drafts how functions are called where the project already says. The code of a function does not
// show everything: a method that only hands ecx on reads it nowhere.
func Declared(known map[uint32]Known) Option {
	return func(p *Program) {
		for a, k := range known {
			s := p.calls[a]
			if s == nil {
				continue
			}
			s.ecx = s.ecx || k.Object && !p.stackThis
			s.stack = max(s.stack, k.Stack)
			if s.pops < 0 {
				s.pops = 0
				if k.Pops {
					s.pops = 4 * k.Stack
				}
			}
		}
	}
}

// Image is the program the drafts are read from.
type Image interface {
	ReadAt(address uint32, n int) ([]byte, error)
	Contains(address uint32) bool
	CodeRange() (start, end uint32)
}

// Program is what the drafts need to know about the whole program: where its functions are and how they are called.
type Program struct {
	img       Image
	starts    map[uint32]bool
	imports   map[uint32]string // address of the slot -> name
	fastcall  bool              // functions take their first arguments in ecx and edx (/Gr)
	stackThis bool              // a method's object is an ordinary stack argument
	lo, hi    uint32
	flows     map[uint32]*flow
	calls     map[uint32]*shape
	cache     map[uint32]*inst
}

// inst is one decoded instruction.
type inst struct {
	x86asm.Inst
	at   uint32
	next uint32
	to   uint32 // where a direct jump or call goes
	rel  bool   // it is one
	rep  byte   // 0xf3 for rep, 0xf2 for repne

	inline *compareInLine // set when it stands for a comparison written in line
	half   bool           // a shift that halves a signed value, rounding toward zero
}

// flow is a function's control flow graph.
type flow struct {
	entry  uint32
	blocks map[uint32][]*inst
	next   map[uint32][]uint32
	tables map[uint32][]uint32 // the jump of a switch -> where each value goes
	chains map[uint32]*chain   // by the address of the jump that ends their block
	number map[uint32][]int    // the jump of a switch -> which entry of its table each value takes, when a table of bytes says so
	others map[uint32]uint32   // the jump of a switch -> where all other values go
}

// shape is how a function is called.
type shape struct {
	ecx, edx bool // it reads the register before it writes it
	pops     int  // bytes its ret takes off the stack; -1 when not known
	stack    int  // how many stack arguments it reads
	stub     bool // it is only a jump through a pointer, so how it is called is not known
}

// registers, by number: eax ecx edx ebx esp ebp esi edi.
const (
	eax = iota
	ecx
	edx
	ebx
	esp
	ebp
	esi
	edi
	registers
)

// register splits a register into its number, its size in bytes, and whether it is one of ah, ch, dh and bh.
func register(r x86asm.Reg) (n, size int, high, ok bool) {
	switch {
	case r >= x86asm.AL && r <= x86asm.BL:
		return int(r - x86asm.AL), 1, false, true
	case r >= x86asm.AH && r <= x86asm.BH:
		return int(r - x86asm.AH), 1, true, true
	case r >= x86asm.AX && r <= x86asm.DI:
		return int(r - x86asm.AX), 2, false, true
	case r >= x86asm.EAX && r <= x86asm.EDI:
		return int(r - x86asm.EAX), 4, false, true
	}
	return 0, 0, false, false
}

// NewProgram reads the control flow and the calling shape of every function that starts holds.
func NewProgram(img Image, starts []uint32, imports map[uint32]string, fastcall bool, options ...Option) *Program {
	p := &Program{img: img, starts: map[uint32]bool{}, imports: imports, fastcall: fastcall, flows: map[uint32]*flow{},
		calls: map[uint32]*shape{}, cache: map[uint32]*inst{}}
	p.lo, p.hi = img.CodeRange()
	for _, a := range starts {
		p.starts[a] = true
	}
	order := append([]uint32(nil), starts...)
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	for _, a := range order {
		if f := p.flow(a); f != nil {
			f.idioms()
			p.flows[a] = f
		}
		p.calls[a] = &shape{pops: -1, stub: p.stubAt(a)}
		if known, ok := p.stubShape(a); ok {
			p.calls[a] = known
		}
	}
	for _, o := range options {
		o(p)
	}
	p.shapes(order)
	return p
}

// stubAt reports whether the function at a is one jump through a pointer at a fixed address, as for an import.
func (p *Program) stubAt(a uint32) bool {
	x := p.inst(a)
	if x == nil || x.Op != x86asm.JMP {
		return false
	}
	m, ok := x.Args[0].(x86asm.Mem)
	return ok && m.Base == 0 && m.Index == 0
}

func (p *Program) code(a uint32) bool { return a >= p.lo && a < p.hi }

func (p *Program) inst(at uint32) *inst {
	if x, ok := p.cache[at]; ok {
		return x
	}
	var x *inst
	for n := 15; n > 0 && x == nil; n -= 7 {
		raw, err := p.img.ReadAt(at, n)
		if err != nil {
			continue
		}
		d, err := x86asm.Decode(raw, 32)
		if err != nil {
			continue
		}
		x = &inst{Inst: d, at: at, next: at + uint32(d.Len)} //nolint:gosec // G115: at most 15
		if r, ok := d.Args[0].(x86asm.Rel); ok {
			x.to, x.rel = x.next+uint32(r), true //nolint:gosec // G115: 32-bit address arithmetic
		}
		for _, b := range raw[:min(d.Len, 3)] {
			if b == 0xf2 || b == 0xf3 {
				x.rep = b
			} else if b != 0x66 {
				break
			}
		}
	}
	p.cache[at] = x
	return x
}

func jumps(op x86asm.Op) bool { return conditions[op] != "" || op == x86asm.JMP }

func (x *inst) last() bool { return jumps(x.Op) || x.Op == x86asm.RET }

// leaves reports whether x is a jump from the function at entry to another function.
func (p *Program) leaves(x *inst, entry uint32) bool {
	return x.Op == x86asm.JMP && x.rel && x.to != entry && p.starts[x.to]
}

// flow follows the function's jumps. It returns nil when the code cannot be followed to its ends.
func (p *Program) flow(entry uint32) *flow {
	f := &flow{entry: entry, blocks: map[uint32][]*inst{}, next: map[uint32][]uint32{}, tables: map[uint32][]uint32{}, chains: map[uint32]*chain{},
		number: map[uint32][]int{}, others: map[uint32]uint32{}}
	type start struct {
		at         uint32
		bound      int64 // the limit of the value compared last, for a jump table
		index      uint32
		haveBounds bool
	}
	leaders := map[uint32]bool{entry: true}
	seen := map[uint32]*inst{}
	work := []start{{at: entry}}
	for len(work) > 0 {
		s := work[len(work)-1]
		work = work[:len(work)-1]
		for at := s.at; seen[at] == nil; {
			x := p.inst(at)
			if x == nil || len(seen) > 4000 {
				return nil
			}
			seen[at] = x
			switch x.Op {
			case x86asm.CMP:
				if k, ok := x.Args[1].(x86asm.Imm); ok {
					s.bound, s.haveBounds = int64(k), true
				}
			case x86asm.MOV, x86asm.MOVZX:
				if m, ok := x.Args[1].(x86asm.Mem); ok && x.MemBytes == 1 && m.Base != 0 && p.code(uint32(m.Disp)) { //nolint:gosec // G115: an address
					s.index = uint32(m.Disp) //nolint:gosec // G115: an address
				}
			}
			if x.Op == x86asm.JMP && !x.rel {
				if to, number := p.table(x, s.bound, s.haveBounds, s.index); to != nil {
					f.tables[at], f.number[at] = to, number
					for _, t := range to {
						leaders[t] = true
						work = append(work, start{at: t})
					}
				}
				break
			}
			if jumps(x.Op) {
				if !p.leaves(x, entry) && (x.to == entry || !p.starts[x.to]) {
					leaders[x.to] = true
					work = append(work, start{x.to, s.bound, s.index, s.haveBounds})
				}
				if x.Op == x86asm.JMP {
					break
				}
				leaders[x.next] = true
			}
			if x.Op == x86asm.RET || x.Op == x86asm.INT || x.Op == x86asm.HLT {
				break
			}
			at = x.next
		}
	}
	for l := range leaders {
		var b []*inst
		at := l
		for seen[at] != nil {
			x := seen[at]
			b = append(b, x)
			if at = x.next; x.last() || leaders[at] {
				break
			}
		}
		if len(b) == 0 {
			return nil
		}
		f.blocks[l] = b
		switch x := b[len(b)-1]; {
		case x.Op == x86asm.RET, p.leaves(x, entry):
		case x.Op == x86asm.JMP && x.rel:
			f.next[l] = []uint32{x.to}
		case x.Op == x86asm.JMP:
			have := map[uint32]bool{}
			for _, t := range f.tables[x.at] {
				if !have[t] {
					have[t] = true
					f.next[l] = append(f.next[l], t)
				}
			}
		case jumps(x.Op):
			f.next[l] = []uint32{x.to, x.next}
		default:
			f.next[l] = []uint32{x.next}
		}
	}
	f.joinRanges()
	splitTails(f)
	f.readChains(entry)
	return f
}

// joinRanges makes the test that keeps a value inside the table of a switch part of the switch: where it goes is the
// default.
func (f *flow) joinRanges() {
	from := map[uint32][]uint32{}
	for b, to := range f.next {
		for _, t := range to {
			from[t] = append(from[t], b)
		}
	}
	for _, b := range sortedBlocks(f) {
		code := f.blocks[b]
		if len(code) == 0 {
			continue
		}
		jump := code[len(code)-1]
		to := f.tables[jump.at]
		if to == nil || b == f.entry {
			continue
		}
		if len(from[b]) != 1 {
			continue
		}
		a := from[b][0]
		head := f.blocks[a]
		n := len(head)
		if a == b || n < 2 {
			continue
		}
		test, compared := head[n-1], head[n-2]
		limit, ok := compared.Args[1].(x86asm.Imm)
		if !ok || compared.Op != x86asm.CMP || int64(limit) != int64(len(to))-1 {
			continue
		}
		var other uint32
		switch {
		case test.Op == x86asm.JA && test.next == b:
			other = test.to
		case test.Op == x86asm.JBE && test.to == b:
			other = test.next
		default:
			continue
		}
		f.others[jump.at] = other
		f.blocks[a] = append(append([]*inst(nil), head[:n-2]...), code...)
		next := []uint32{other}
		for _, t := range f.next[b] {
			if t != other {
				next = append(next, t)
			}
		}
		f.next[a] = next
		delete(f.blocks, b)
		delete(f.next, b)
	}
}

// table reads the table of a switch: where each value goes, and through which entry when a table of bytes selects it.
// nil when the jump is something else.
func (p *Program) table(x *inst, bound int64, known bool, index uint32) (to []uint32, number []int) {
	m, ok := x.Args[0].(x86asm.Mem)
	if !ok || m.Index == 0 || m.Scale != 4 || m.Base != 0 || !known || bound < 0 || bound > 600 || !p.code(uint32(m.Disp)) { //nolint:gosec // G115: an address
		return nil, nil
	}
	at := uint32(m.Disp) //nolint:gosec // G115: an address
	to = make([]uint32, 0, bound+1)
	for i := uint32(0); i <= uint32(bound); i++ { //nolint:gosec // G115: at most 600
		k := i
		if index != 0 {
			b, err := p.img.ReadAt(index+i, 1)
			if err != nil {
				return nil, nil
			}
			k = uint32(b[0])
			number = append(number, int(b[0]))
		}
		b, err := p.img.ReadAt(at+4*k, 4)
		if err != nil {
			return nil, nil
		}
		t := binary.LittleEndian.Uint32(b)
		if !p.code(t) {
			return nil, nil
		}
		to = append(to, t)
	}
	return to, number
}

// set is a set of registers.
type set uint16

func (s set) has(r int) bool { return s&(1<<r) != 0 }

const scratch = set(1<<eax | 1<<ecx | 1<<edx)

// touches is what an instruction reads and writes. A call's own registers are the caller's to add.
func touches(x *inst) (reads, writes set) {
	if c := x.inline; c != nil {
		reads = 1<<c.a | 1<<c.b
		if c.name != "strcmp" {
			reads |= 1 << ecx
		}
		return reads, c.writes
	}
	add := func(s *set, r x86asm.Reg) {
		if n, _, _, ok := register(r); ok {
			*s |= 1 << n
		}
	}
	if r, ok := x.Args[0].(x86asm.Reg); ok && x.Args[0] == x.Args[1] && (x.Op == x86asm.XOR || x.Op == x86asm.SUB || x.Op == x86asm.SBB) {
		add(&writes, r) // it clears the register, or fills it from the carry, whatever it held
		return reads, writes
	}
	for i, a := range x.Args {
		if a == nil {
			break
		}
		switch a := a.(type) {
		case x86asm.Mem:
			add(&reads, a.Base)
			add(&reads, a.Index)
		case x86asm.Reg:
			dest := i == 0
			switch x.Op {
			case x86asm.CMP, x86asm.TEST, x86asm.PUSH, x86asm.CALL, x86asm.JMP, x86asm.DIV, x86asm.IDIV, x86asm.MUL:
				dest = false
			}
			if !dest {
				add(&reads, a)
				continue
			}
			add(&writes, a)
			switch {
			case x.Op == x86asm.MOV, x.Op == x86asm.LEA, x.Op == x86asm.MOVZX, x.Op == x86asm.MOVSX, x.Op == x86asm.POP, setConditions[x.Op] != "":
			case x.Op == x86asm.IMUL && x.Args[2] != nil:
			default:
				add(&reads, a)
			}
		}
	}
	switch x.Op {
	case x86asm.CDQ:
		reads, writes = reads|1<<eax, writes|1<<edx
	case x86asm.MUL, x86asm.DIV, x86asm.IDIV:
		reads, writes = reads|1<<eax, writes|1<<eax|1<<edx
		if x.Op != x86asm.MUL {
			reads |= 1 << edx
		}
	case x86asm.IMUL:
		if x.Args[1] == nil {
			reads, writes = reads|1<<eax, writes|1<<eax|1<<edx
		}
	case x86asm.MOVSB, x86asm.MOVSW, x86asm.MOVSD:
		reads, writes = reads|1<<esi|1<<edi, writes|1<<esi|1<<edi
	case x86asm.STOSB, x86asm.STOSW, x86asm.STOSD:
		reads, writes = reads|1<<eax|1<<edi, writes|1<<edi
	case x86asm.SCASB:
		reads, writes = reads|1<<eax|1<<edi, writes|1<<edi
	case x86asm.CMPSB, x86asm.CMPSD:
		reads, writes = reads|1<<esi|1<<edi, writes|1<<esi|1<<edi
	case x86asm.CALL:
		writes |= scratch
	}
	if x.rep != 0 {
		reads, writes = reads|1<<ecx, writes|1<<ecx
	}
	return reads, writes
}

// shapes works out how each function is called. A register argument is one that a function reads before writing it, or
// passes on to a function that takes one, so it goes round until nothing changes.
func (p *Program) shapes(order []uint32) {
	for _, a := range order {
		f, s := p.flows[a], p.calls[a]
		if f == nil {
			continue
		}
		for _, b := range f.blocks {
			if x := b[len(b)-1]; x.Op == x86asm.RET {
				s.pops = 0
				if n, ok := x.Args[0].(x86asm.Imm); ok {
					s.pops = int(n)
				}
			}
		}
	}
	for changed, round := true, 0; changed && round < 12; round++ {
		changed = false
		for _, a := range order {
			f, s := p.flows[a], p.calls[a]
			if f == nil {
				continue
			}
			if !s.ecx && (p.fastcall || !p.stackThis) && p.takes(a, f, ecx) {
				s.ecx, changed = true, true
			}
			if !s.edx && p.fastcall && p.takes(a, f, edx) {
				s.edx, changed = true, true
			}
			if s.pops < 0 {
				for _, l := range sortedBlocks(f) {
					b := f.blocks[l]
					if x := b[len(b)-1]; p.leaves(x, a) && p.calls[x.to].pops >= 0 {
						s.pops, changed = p.calls[x.to].pops, true
						break
					}
				}
			}
		}
	}
	for _, a := range order {
		if f := p.flows[a]; f != nil {
			p.calls[a].stack = p.stackArguments(a, f)
		}
	}
}

func sortedBlocks(f *flow) []uint32 {
	out := make([]uint32, 0, len(f.blocks))
	for l := range f.blocks {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// callAt reports whether a call is at the address.
func (p *Program) callAt(at uint32) bool {
	x := p.inst(at)
	return x != nil && x.Op == x86asm.CALL
}

// takes reports whether the function reads register r before it writes it.
func (p *Program) takes(entry uint32, f *flow, r int) bool {
	seen, work := map[uint32]bool{}, []uint32{entry}
	for len(work) > 0 {
		b := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[b] {
			continue
		}
		seen[b] = true
		written := false
		for _, x := range f.blocks[b] {
			reads, writes := touches(x)
			if x.Op == x86asm.PUSH && !p.fastcall && x.at-entry < 8 && x.Args[0] == x86asm.Arg(x86asm.ECX) && !p.callAt(x.next) {
				reads = 0 // room for a local
			}
			if (x.Op == x86asm.CALL || p.leaves(x, entry)) && x.rel {
				if s := p.calls[x.to]; s != nil && (r == ecx && s.ecx || r == edx && s.edx) {
					return true
				}
				written = true
				break
			}
			// A member that a library exports takes its object in ecx: a call of one while ecx is still as it came
			// passes this function's own object on.
			if r == ecx && x.Op == x86asm.CALL && p.callsMember(x) {
				return true
			}
			if reads.has(r) {
				return true
			}
			if writes.has(r) {
				written = true
				break
			}
		}
		if !written {
			work = append(work, f.next[b]...)
		}
	}
	return false
}

// highDead reports whether the straight code after x overwrites edx, or returns, before anything reads it.
func (p *Program) highDead(x *inst) bool {
	for at, n := x.next, 0; n < 64; n++ {
		y := p.inst(at)
		if y == nil {
			return false
		}
		if y.Op == x86asm.RET {
			return true
		}
		reads, writes := touches(y)
		if reads.has(edx) || y.Op == x86asm.CALL || y.rel {
			return false
		}
		if writes.has(edx) {
			return true
		}
		at = y.next
	}
	return false
}

// callsMember reports whether x calls, through its slot, an imported member function that is not static.
func (p *Program) callsMember(x *inst) bool {
	m, ok := x.Args[0].(x86asm.Mem)
	if !ok || m.Base != 0 || m.Index != 0 {
		return false
	}
	_, member := parseMember(p.imports[uint32(m.Disp)]) //nolint:gosec // G115: an address
	return member
}

// stackArguments counts the stack arguments a function reads, by following the stack pointer.
func (p *Program) stackArguments(entry uint32, f *flow) int {
	type at struct {
		block  uint32
		sp, bp int
		frame  bool
	}
	most := 0
	seen, work := map[uint32]bool{}, []at{{block: entry}}
	for len(work) > 0 {
		s := work[len(work)-1]
		work = work[:len(work)-1]
		if seen[s.block] {
			continue
		}
		seen[s.block] = true
		for _, x := range f.blocks[s.block] {
			for _, a := range x.Args {
				m, ok := a.(x86asm.Mem)
				if !ok || m.Segment != 0 {
					continue
				}
				off := 0
				switch {
				case m.Base == x86asm.ESP:
					off = s.sp + int(m.Disp)
				case m.Base == x86asm.EBP && s.frame:
					off = s.bp + int(m.Disp)
				}
				most = max(most, off/4)
			}
			toESP := x.Args[0] == x86asm.Arg(x86asm.ESP)
			switch x.Op {
			case x86asm.PUSH:
				s.sp -= 4
			case x86asm.POP:
				s.sp += 4
			case x86asm.ADD, x86asm.SUB:
				if k, ok := x.Args[1].(x86asm.Imm); ok && toESP {
					if x.Op == x86asm.SUB {
						k = -k
					}
					s.sp += int(k)
				}
			case x86asm.MOV:
				if x.Args[0] == x86asm.Arg(x86asm.EBP) && x.Args[1] == x86asm.Arg(x86asm.ESP) {
					s.bp, s.frame = s.sp, true
				} else if toESP && x.Args[1] == x86asm.Arg(x86asm.EBP) && s.frame {
					s.sp = s.bp
				}
			case x86asm.ENTER: // push ebp; mov ebp,esp; sub esp,n
				if size, ok := x.Args[0].(x86asm.Imm); ok {
					s.sp -= 4
					s.bp, s.frame = s.sp, true
					s.sp -= int(size)
				}
			case x86asm.LEAVE:
				if s.frame {
					s.sp = s.bp + 4
				}
			case x86asm.CALL:
				if c := p.calls[x.to]; x.rel && c != nil && c.pops > 0 {
					s.sp += c.pops
				}
			}
		}
		for _, t := range f.next[s.block] {
			work = append(work, at{t, s.sp, s.bp, s.frame})
		}
	}
	return min(most, 24)
}

// conditions spells a conditional jump as a comparison; u marks an unsigned one, 0 one with zero.
var conditions = map[x86asm.Op]string{x86asm.JE: "==", x86asm.JNE: "!=", x86asm.JL: "<", x86asm.JGE: ">=", x86asm.JLE: "<=",
	x86asm.JG: ">", x86asm.JB: "<u", x86asm.JAE: ">=u", x86asm.JBE: "<=u", x86asm.JA: ">u", x86asm.JS: "<0", x86asm.JNS: ">=0", x86asm.JO: never}

var setConditions = map[x86asm.Op]string{x86asm.SETE: "==", x86asm.SETNE: "!=", x86asm.SETL: "<", x86asm.SETGE: ">=",
	x86asm.SETLE: "<=", x86asm.SETG: ">", x86asm.SETB: "<u", x86asm.SETAE: ">=u", x86asm.SETBE: "<=u", x86asm.SETA: ">u",
	x86asm.SETS: "<0", x86asm.SETNS: ">=0"}
