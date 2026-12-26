// Package lift writes C candidates for whole functions from their 32-bit x86 instructions: register values are followed
// through each basic block and written back as expressions, calls, stores, conditional jumps and gotos. It proves nothing:
// a candidate is only a guess at the source, which the gate compiles and compares. Anything it cannot follow is refused.
package lift

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Image answers what the lifter needs to know about the program around the function.
type Image interface {
	// Code reports whether va lies in the program's code.
	Code(va uint32) bool
	// Data reports whether va lies in the program's data.
	Data(va uint32) bool
	// CalleePop is the number of argument bytes the function at va removes itself; ok is false when it cannot be read.
	CalleePop(va uint32) (bytes int, ok bool)
}

// Options are the choices the instructions do not settle. Each combination gives one candidate.
type Options struct {
	Void   bool // the function returns nothing
	Narrow bool // bytes and words loaded or compared as such are declared char and short
	Order  int  // the order in which the register variables are declared (0, 1 or 2)
	UChar  bool // byte accesses through a pointer are unsigned
	Carry  bool // register values known on every way to a label are kept there
	// Dialect is the compiler the source is for.
	Dialect Dialect
}

// Source is a lifted function: the text below the header line.
type Source struct{ Text string }

// reused is the refusal of a call whose result is read twice; the lifter then keeps that call's result in a local.
type reused struct{ call int }

func (r reused) Error() string { return fmt.Sprintf("the result of call %d is read twice", r.call) }

type call struct {
	n    int
	text string
}

type value struct {
	s string
	c *call // set when the value is exactly the result of a call that was not kept in a local
}

type function struct {
	known    bool // the argument count is known
	stdcall  bool
	argTypes []string
	varargs  bool // called with different counts: declared (...)
}

type global struct{ size int }

type flags struct {
	set  bool
	zero bool // the flags compare a with zero
	a, b string
}

type refusal struct{ err error }

type lifter struct {
	img    Image
	opt    Options
	temps  map[int]bool
	va     uint32
	ins    []x86asm.Inst
	at     []uint32
	index  map[uint32]int
	out    []string
	reg    map[string]value
	stack  []value
	width  map[string]int // registers last loaded as a byte or a word
	sizes  []int          // the width of each pushed value, beside stack
	psize  map[int]map[int]bool
	params int
	locals map[int]int
	funcs  map[string]*function
	globs  map[string]*global
	used   map[string]bool
	saved  map[uint32][]map[string]value
	spent  map[*call]bool
	pend   *call
	flag   flags
	calls  int
	kept   []string
	retw   map[int]bool
}

var regVars = []string{"ebx", "esi", "edi"}

// maxParams bounds the parameter index a frame access may name. A larger displacement is data read as code, and would
// otherwise size the parameter list from four bytes of the input.
const maxParams = 64

var typeOf = map[int]string{1: "char", 2: "short", 4: "int"}

func isRegVar(r string) bool { return r == "ebx" || r == "esi" || r == "edi" }

func (l *lifter) refuse(format string, args ...any) {
	panic(refusal{fmt.Errorf(format, args...)})
}

// name gives a register's 32-bit name and its width in bytes.
func (l *lifter) name(r x86asm.Reg) (string, int) {
	names := []string{"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"}
	switch {
	case r >= x86asm.EAX && r <= x86asm.EDI:
		return names[r-x86asm.EAX], 4
	case r >= x86asm.AX && r <= x86asm.DI:
		return names[r-x86asm.AX], 2
	case r >= x86asm.AL && r <= x86asm.BL:
		return names[r-x86asm.AL], 1
	}
	l.refuse("register %v", r)
	return "", 0
}

func (l *lifter) flush() {
	if l.pend != nil {
		l.out = append(l.out, l.pend.text+";")
		l.pend = nil
	}
}

// consume drops the pending call when text holds it, so that it is not also written as a statement.
func (l *lifter) consume(text string) {
	if l.pend != nil && strings.Contains(text, l.pend.text) {
		l.pend = nil
	}
}

func (l *lifter) take(v value) value {
	switch {
	case v.c != nil && v.c == l.pend:
		l.pend = nil
		l.spent[v.c] = true
	case v.c != nil && l.spent[v.c]:
		panic(refusal{reused{v.c.n}})
	}
	return v
}

func (l *lifter) val(r string) string {
	if isRegVar(r) {
		l.used[r] = true
		return "r_" + r
	}
	if r == "ebp" || r == "esp" {
		l.refuse("%s as a value", r)
	}
	v, ok := l.reg[r]
	if !ok {
		l.refuse("unknown register %s", r)
	}
	return l.take(v).s
}

func (l *lifter) glob(a uint32, size int) string {
	name := fmt.Sprintf("g_%08x", a)
	if _, ok := l.globs[name]; !ok {
		l.globs[name] = &global{size}
	}
	return name
}

func number(v uint32) string {
	s := int64(int32(v)) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	switch {
	case s > -10 && s < 10:
		return fmt.Sprintf("%d", s)
	case s < 0:
		return fmt.Sprintf("-0x%x", -s)
	}
	return fmt.Sprintf("0x%x", s)
}

func (l *lifter) imm(v uint32) string {
	switch {
	case l.img.Data(v):
		return "(int)&" + l.glob(v, 1)
	case v >= 0x1000 && l.img.Code(v):
		name := fmt.Sprintf("fn_%08x", v)
		if _, ok := l.funcs[name]; !ok {
			l.funcs[name] = &function{}
		}
		return "(int)" + name
	}
	return number(v)
}

// local names the parameter or local at [ebp+off], read or written with size bytes.
func (l *lifter) local(off, size int) string {
	if off >= 8 {
		n := (off - 8) / 4
		if n >= maxParams {
			l.refuse("a parameter at [ebp+%#x] is past the %d parameters a function takes", off, maxParams)
		}
		if n+1 > l.params {
			l.params = n + 1
		}
		name := fmt.Sprintf("a%d", n)
		if l.psize[n] == nil {
			l.psize[n] = map[int]bool{}
		}
		if rest := (off - 8) % 4; rest != 0 {
			l.psize[n][4] = true
			return fmt.Sprintf("*((%s *)&%s + %d)", typeOf[size], name, rest/size)
		}
		l.psize[n][size] = true
		if size == 4 {
			return name
		}
		return fmt.Sprintf("*(%s *)&%s", typeOf[size], name)
	}
	if off >= 0 {
		l.refuse("the saved frame is read")
	}
	if _, ok := l.locals[-off]; !ok {
		l.locals[-off] = size
	}
	name := fmt.Sprintf("v%d", -off)
	if l.locals[-off] == size {
		return name
	}
	return fmt.Sprintf("*(%s *)&%s", typeOf[size], name)
}

func (l *lifter) mem(m x86asm.Mem, size int) string {
	if typeOf[size] == "" || m.Segment != 0 {
		l.refuse("an operand of %d bytes or with a segment", size)
	}
	var base, index string
	if m.Base != 0 {
		base, _ = l.name(m.Base)
	}
	if m.Index != 0 {
		index, _ = l.name(m.Index)
	}
	if base == "ebp" && index == "" {
		return l.local(int(int32(m.Disp)), size) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	}
	d := uint32(m.Disp) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	if base == "" && index == "" {
		g := l.glob(d, size)
		if l.globs[g].size == size {
			return g
		}
		return fmt.Sprintf("*(%s *)&%s", typeOf[size], g)
	}
	var parts []string
	if index != "" {
		if m.Scale > 1 {
			parts = append(parts, fmt.Sprintf("%s * %d", l.val(index), m.Scale))
		} else {
			parts = append(parts, l.val(index))
		}
	}
	if base != "" {
		parts = append([]string{l.val(base)}, parts...)
	}
	switch {
	case l.img.Data(d):
		parts = append([]string{"(char *)&" + l.glob(d, 1)}, parts...)
	case d != 0:
		parts = append(parts, fmt.Sprintf("%d", int32(d))) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	}
	t := typeOf[size]
	if l.opt.UChar && size == 1 {
		t = "unsigned char"
	}
	return fmt.Sprintf("*(%s *)(%s)", t, strings.Join(parts, " + "))
}

// width is the number of bytes of operand a of the instruction.
func (l *lifter) widthOf(i x86asm.Inst, a x86asm.Arg) int {
	switch x := a.(type) {
	case x86asm.Reg:
		_, w := l.name(x)
		return w
	case x86asm.Mem:
		return i.MemBytes
	}
	return i.DataSize / 8
}

func (l *lifter) src(i x86asm.Inst, a x86asm.Arg) string {
	switch x := a.(type) {
	case x86asm.Reg:
		r, w := l.name(x)
		v := l.val(r)
		if w < 4 {
			return "(" + typeOf[w] + ")" + v
		}
		return v
	case x86asm.Imm:
		return l.imm(uint32(x)) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	case x86asm.Mem:
		return l.mem(x, i.MemBytes)
	}
	l.refuse("operand %v", a)
	return ""
}

func (l *lifter) setReg(r, v string, c *call) {
	if isRegVar(r) {
		l.used[r] = true
		if l.pend != nil && !strings.Contains(v, l.pend.text) {
			l.flush()
		} else {
			l.pend = nil
		}
		l.out = append(l.out, fmt.Sprintf("r_%s = %s;", r, v))
		return
	}
	if r == "eax" && l.pend != nil && !strings.Contains(v, l.pend.text) {
		l.flush()
	}
	l.reg[r] = value{v, c}
	delete(l.width, r)
}

func args(i x86asm.Inst) []x86asm.Arg {
	var out []x86asm.Arg
	for _, a := range i.Args {
		if a == nil {
			break
		}
		out = append(out, a)
	}
	return out
}

func (l *lifter) target(k int) (uint32, bool) {
	rel, ok := l.ins[k].Args[0].(x86asm.Rel)
	if !ok {
		return 0, false
	}
	return l.at[k] + uint32(l.ins[k].Len) + uint32(int32(rel)), true //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
}

func isJump(op x86asm.Op) bool { return op == x86asm.JMP || conditions[op] != "" }

var conditions = map[x86asm.Op]string{
	x86asm.JE: "==", x86asm.JNE: "!=", x86asm.JG: ">", x86asm.JGE: ">=", x86asm.JL: "<", x86asm.JLE: "<=",
	x86asm.JA: ">", x86asm.JAE: ">=", x86asm.JB: "<", x86asm.JBE: "<=", x86asm.JS: "<", x86asm.JNS: ">=",
}

var binary = map[x86asm.Op]string{
	x86asm.ADD: "+", x86asm.SUB: "-", x86asm.AND: "&", x86asm.OR: "|", x86asm.XOR: "^",
	x86asm.SHL: "<<", x86asm.SHR: ">>", x86asm.SAR: ">>", x86asm.IMUL: "*",
}

func (l *lifter) decode(code []byte) {
	for off := 0; off < len(code); {
		i, err := x86asm.Decode(code[off:], 32)
		if err != nil {
			l.refuse("undecodable at +0x%x", off)
		}
		l.index[l.va+uint32(off)] = len(l.ins)
		l.ins, l.at = append(l.ins, i), append(l.at, l.va+uint32(off))
		off += i.Len
	}
	n := len(l.ins)
	if n == 0 || (l.ins[n-1].Op != x86asm.RET && l.ins[n-1].Op != x86asm.JMP) {
		l.refuse("no return or jump at the end")
	}
}

// restOnlyReturns reports whether only the epilogue follows from instruction k.
func (l *lifter) restOnlyReturns(k int) bool {
	for ; k < len(l.ins); k++ {
		switch l.ins[k].Op {
		case x86asm.POP, x86asm.LEAVE, x86asm.RET:
		case x86asm.MOV:
			if l.ins[k].Args[0] != x86asm.ESP {
				return false
			}
		default:
			return false
		}
	}
	return true
}

// ternary reads "jcc L1; mov r,A; jmp L2; L1: mov r,B; L2:", which the compilers write for a conditional expression.
func (l *lifter) ternary(k int, jumps map[uint32]int) (r, other, taken string, end int, ok bool) {
	t, _ := l.target(k)
	ti, found := l.index[t]
	if k+3 >= len(l.ins) || !found || ti != k+3 || l.ins[k+2].Op != x86asm.JMP {
		return
	}
	join, _ := l.target(k + 2)
	e, found := l.index[join]
	if !found || e != ti+1 || jumps[t] != 1 || jumps[join] != 1 {
		return
	}
	load := func(i x86asm.Inst) (x86asm.Reg, bool) {
		d, isReg := i.Args[0].(x86asm.Reg)
		if !isReg {
			return 0, false
		}
		return d, i.Op == x86asm.MOV || ((i.Op == x86asm.XOR || i.Op == x86asm.SUB) && i.Args[1] == i.Args[0])
	}
	ra, okA := load(l.ins[k+1])
	rb, okB := load(l.ins[ti])
	if !okA || !okB {
		return
	}
	a, _ := l.name(ra)
	b, _ := l.name(rb)
	if a != b || isRegVar(a) {
		return
	}
	get := func(i x86asm.Inst) string {
		if i.Op != x86asm.MOV {
			return "0"
		}
		return l.src(i, i.Args[1])
	}
	return a, get(l.ins[k+1]), get(l.ins[ti]), e, true
}

//nolint:gocyclo // one case per instruction
func (l *lifter) run() (retPop int) {
	targets, jumps := map[uint32]bool{}, map[uint32]int{}
	retPop = -1
	for k, i := range l.ins {
		if isJump(i.Op) {
			t, ok := l.target(k)
			if _, inside := l.index[t]; !ok || !inside {
				l.refuse("a jump out of the function")
			}
			targets[t] = true
			jumps[t]++
		}
		if i.Op == x86asm.RET && retPop < 0 {
			retPop = 0
			if n, ok := i.Args[0].(x86asm.Imm); ok {
				retPop = int(n)
			}
		}
	}
	if retPop < 0 {
		l.refuse("no return")
	}
	l.params = retPop / 4
	if l.params > maxParams {
		l.refuse("a return that pops %#x bytes is past the %d parameters a function takes", retPop, maxParams)
	}
	framed := l.ins[0].Op == x86asm.ENTER || (l.ins[0].Op == x86asm.PUSH && l.ins[0].Args[0] == x86asm.EBP)
	if !framed {
		for _, i := range l.ins {
			for _, a := range args(i) {
				m, isMem := a.(x86asm.Mem)
				if a == x86asm.EBP || (isMem && (m.Base == x86asm.EBP || m.Base == x86asm.ESP)) || i.Op == x86asm.LEAVE {
					l.refuse("ebp or esp used without a frame")
				}
			}
		}
	}
	prologue := true
	for k := 0; k < len(l.ins); k++ {
		i, pc := l.ins[k], l.at[k]
		ops := args(i)
		m := i.Op
		if targets[pc] {
			if v, ok := l.reg["eax"]; !l.opt.Void && ok && (v.c == nil || !l.spent[v.c]) && l.restOnlyReturns(k) && l.ins[k-1].Op != x86asm.JMP {
				l.consume(v.s)
				l.flush()
				l.out = append(l.out, "return "+v.s+";")
			}
			l.flush()
			states := l.saved[pc]
			if k > 0 && l.ins[k-1].Op != x86asm.JMP && l.ins[k-1].Op != x86asm.RET && l.ins[k-1].Op != x86asm.NOP {
				states = append(states, clone(l.reg))
			}
			l.reg, l.width = map[string]value{}, map[string]int{}
			if l.opt.Carry && len(states) > 0 {
				for r, v := range states[0] {
					same := v.c == nil
					for _, s := range states[1:] {
						same = same && s[r] == v
					}
					if same {
						l.reg[r] = v
					}
				}
			}
			l.out = append(l.out, fmt.Sprintf("L%x:;", pc-l.va))
			prologue = false
		}
		if prologue {
			switch {
			case m == x86asm.PUSH && ops[0] == x86asm.EBP, m == x86asm.ENTER,
				m == x86asm.SUB && ops[0] == x86asm.ESP, m == x86asm.MOV && ops[0] == x86asm.EBP:
				continue
			case m == x86asm.PUSH && (ops[0] == x86asm.EBX || ops[0] == x86asm.ESI || ops[0] == x86asm.EDI) && k < 6:
				continue
			case m == x86asm.PUSH && ops[0] == x86asm.ECX && framed && k >= 2 && k <= 3: // room for a local
				continue
			default:
				prologue = false
			}
		}
		switch {
		case m == x86asm.NOP:
		case m == x86asm.PUSH:
			width := 4
			if r, isReg := ops[0].(x86asm.Reg); isReg {
				name, _ := l.name(r)
				if w, ok := l.width[name]; ok && l.opt.Narrow {
					width = w
				}
			}
			l.stack, l.sizes = append(l.stack, value{s: l.src(i, ops[0])}), append(l.sizes, width)
		case m == x86asm.MOV && (ops[0] == x86asm.EBP || ops[0] == x86asm.ESP):
		case (m == x86asm.ADD || m == x86asm.SUB) && ops[0] == x86asm.ESP:
		case m == x86asm.POP:
			switch ops[0] {
			case x86asm.ECX, x86asm.EDX, x86asm.EBP, x86asm.EBX, x86asm.ESI, x86asm.EDI:
			default:
				l.refuse("pop %v", ops[0])
			}
		case m == x86asm.CALL:
			l.call(k)
		case m == x86asm.MOV:
			v := l.src(i, ops[1])
			if d, isReg := ops[0].(x86asm.Reg); isReg {
				r, w := l.name(d)
				var c *call
				if s, ok := ops[1].(x86asm.Reg); ok && w == 4 {
					if name, _ := l.name(s); !isRegVar(name) {
						c = l.reg[name].c
					}
				}
				l.setReg(r, v, c)
				if _, fromReg := ops[1].(x86asm.Reg); w < 4 && !fromReg {
					l.width[r] = w
				}
				break
			}
			opMem, _ := ops[0].(x86asm.Mem) // the decoder gives this operation this operand
			t := l.mem(opMem, i.MemBytes)
			l.flush()
			l.out = append(l.out, t+" = "+v+";")
			if s, ok := ops[1].(x86asm.Reg); ok {
				if name, _ := l.name(s); !isRegVar(name) {
					l.reg[name] = value{s: t}
				}
			}
		case m == x86asm.MOVSX || m == x86asm.MOVZX:
			cast := typeOf[l.widthOf(i, ops[1])]
			v := l.src(i, ops[1])
			if m == x86asm.MOVZX {
				cast = "unsigned " + cast
			}
			opReg, _ := ops[0].(x86asm.Reg) // the decoder gives this operation this operand
			r, _ := l.name(opReg)
			l.setReg(r, "("+cast+")"+v, nil)
		case m == x86asm.LEA:
			opMem, _ := ops[1].(x86asm.Mem) // the decoder gives this operation this operand
			mm := opMem
			opReg, _ := ops[0].(x86asm.Reg) // the decoder gives this operation this operand
			r, _ := l.name(opReg)
			if mm.Base == x86asm.EBP && mm.Index == 0 {
				l.setReg(r, "(int)&"+l.local(int(int32(mm.Disp)), 4), nil) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
				break
			}
			var parts []string
			if mm.Base != 0 {
				b, _ := l.name(mm.Base)
				parts = append(parts, l.val(b))
			}
			if mm.Index != 0 {
				x, _ := l.name(mm.Index)
				parts = append(parts, fmt.Sprintf("%s * %d", l.val(x), mm.Scale))
			}
			if mm.Disp != 0 {
				parts = append(parts, fmt.Sprintf("%d", int32(mm.Disp))) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
			}
			l.setReg(r, "("+strings.Join(parts, " + ")+")", nil)
		case (m == x86asm.XOR || m == x86asm.SUB) && ops[0] == ops[1] && isReg(ops[0]):
			opReg, _ := ops[0].(x86asm.Reg) // the decoder gives this operation this operand
			r, _ := l.name(opReg)
			l.setReg(r, "0", nil)
		case m == x86asm.SBB && k > 0 && l.ins[k-1].Op == x86asm.CMP && ops[0] == ops[1] && isReg(ops[0]) && l.flag.set:
			l.consume(l.flag.a + l.flag.b)
			opReg, _ := ops[0].(x86asm.Reg) // the decoder gives this operation this operand
			r, _ := l.name(opReg)
			l.setReg(r, fmt.Sprintf("((unsigned)%s < (unsigned)%s ? -1 : 0)", l.flag.a, l.flag.b), nil)
			l.flag = flags{}
		case (m == x86asm.OR || m == x86asm.TEST) && ops[0] == ops[1] && isReg(ops[0]):
			l.flag = flags{set: true, zero: true, a: l.src(i, ops[0]), b: "0"}
		case m == x86asm.CMP:
			a, b := l.src(i, ops[0]), l.src(i, ops[1])
			if w := l.widthOf(i, ops[0]); l.opt.Narrow && w < 4 {
				if _, isImm := ops[1].(x86asm.Imm); isImm {
					cast := "(" + typeOf[w] + ")"
					b = cast + b
					if !strings.HasPrefix(a, cast) {
						a = cast + a
					}
				}
			}
			l.flag = flags{set: true, a: a, b: b}
		case m == x86asm.TEST:
			a := l.src(i, ops[0])
			l.flag = flags{set: true, zero: true, a: "(" + a + " & " + l.src(i, ops[1]) + ")", b: "0"}
		case binary[m] != "" || m == x86asm.INC || m == x86asm.DEC || m == x86asm.NEG || m == x86asm.NOT:
			l.arithmetic(i, ops)
		case m == x86asm.JMP:
			t, _ := l.target(k)
			// A jump to the epilogue returns what eax holds: a pending call is then part of the return, not a
			// statement before it.
			v, ok := l.reg["eax"]
			returns := l.restOnlyReturns(l.index[t])
			give := returns && !l.opt.Void && ok && (v.c == nil || !l.spent[v.c])
			if give {
				l.consume(v.s)
			}
			l.flush()
			if len(l.stack) > 0 {
				l.refuse("arguments pushed across a jump")
			}
			l.saved[t] = append(l.saved[t], clone(l.reg))
			switch {
			// A jump to the very next instruction, the epilogue, is what Borland leaves for a return with dead code
			// behind it: without that code the compiler writes no jump.
			case l.opt.Dialect.DeadJump && returns && k+1 < len(l.ins) && t == l.at[k+1] && (give || l.opt.Void):
				value := ""
				if give {
					value = " " + v.s
				}
				l.out = append(l.out, fmt.Sprintf("return%s; goto e%x; e%x:;", value, pc-l.va, pc-l.va))
			case give:
				l.out = append(l.out, "return "+v.s+";")
			case returns && l.opt.Void:
				l.out = append(l.out, "return;")
			default:
				l.out = append(l.out, fmt.Sprintf("goto L%x;", t-l.va))
			}
			l.reg = map[string]value{}
		case conditions[m] != "":
			if !l.flag.set {
				l.refuse("a condition on flags that are not followed")
			}
			a, b := l.flag.a, l.flag.b
			l.consume(a + b)
			l.flush()
			if m == x86asm.JA || m == x86asm.JAE || m == x86asm.JB || m == x86asm.JBE {
				a = "(unsigned)" + a
			}
			var cond string
			switch {
			case l.flag.zero && m == x86asm.JNE:
				cond = a
			case l.flag.zero && m == x86asm.JE:
				cond = "!(" + a + ")"
			default:
				cond = a + " " + conditions[m] + " " + b
			}
			if r, other, taken, end, ok := l.ternary(k, jumps); ok {
				l.setReg(r, "(("+cond+") ? "+taken+" : "+other+")", nil)
				l.flag = flags{}
				k = end - 1
				delete(targets, l.at[end])
				continue
			}
			t, _ := l.target(k)
			l.saved[t] = append(l.saved[t], clone(l.reg))
			l.out = append(l.out, fmt.Sprintf("if (%s) goto L%x;", cond, t-l.va))
		case m == x86asm.LEAVE:
		case m == x86asm.RET:
			v, ok := l.reg["eax"]
			give := !l.opt.Void && ok && (v.c == nil || !l.spent[v.c])
			if give {
				l.consume(v.s)
			}
			l.flush()
			if give {
				w, narrow := l.width["eax"]
				if !narrow {
					w = 4
				}
				l.retw[w] = true
				l.out = append(l.out, "return "+v.s+";")
			} else if l.opt.Void && k != len(l.ins)-1 { // a bare return in a function with a value does not compile
				l.out = append(l.out, "return;")
			}
			l.reg = map[string]value{}
		default:
			l.refuse("instruction %v", m)
		}
	}
	if len(l.stack) > 0 {
		l.refuse("arguments pushed and never used")
	}
	return retPop
}

func isReg(a x86asm.Arg) bool { _, ok := a.(x86asm.Reg); return ok }

func clone(m map[string]value) map[string]value {
	out := make(map[string]value, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func (l *lifter) call(k int) {
	i := l.ins[k]
	l.flush()
	clean := 0
	j := k + 1
	for j < len(l.ins) && l.ins[j].Op == x86asm.POP && l.ins[j].Args[0] == x86asm.ECX {
		clean += 4
		j++
	}
	if j < len(l.ins) && l.ins[j].Op == x86asm.ADD && l.ins[j].Args[0] == x86asm.ESP {
		if n, ok := l.ins[j].Args[1].(x86asm.Imm); ok {
			clean = int(n)
		}
	}
	var fn, name string
	var n int
	var stdcall bool
	if t, ok := l.target(k); ok {
		name = fmt.Sprintf("fn_%08x", t)
		if clean > 0 {
			n = clean / 4
		} else if pop, ok := l.img.CalleePop(t); ok && pop > 0 {
			n, stdcall = pop/4, true
		}
		fn = name
	} else {
		target := l.src(i, i.Args[0])
		n, stdcall = len(l.stack), true
		conv := "__stdcall "
		if clean > 0 {
			n, stdcall, conv = clean/4, false, "__cdecl "
		}
		types := "void"
		if n > 0 {
			types = strings.TrimSuffix(strings.Repeat("int, ", n), ", ")
		}
		fn = fmt.Sprintf("(*(int (%s*)(%s))%s)", conv, types, target)
	}
	if n > len(l.stack) {
		l.refuse("a call with more arguments than were pushed")
	}
	var list, types []string
	for a := 0; a < n; a++ {
		top := len(l.stack) - 1
		list = append(list, l.stack[top].s)
		types = append(types, typeOf[l.sizes[top]])
		l.stack, l.sizes = l.stack[:top], l.sizes[:top]
	}
	if name != "" {
		had := l.funcs[name]
		varargs := had != nil && had.known && (had.varargs || len(had.argTypes) != len(types))
		if varargs && (stdcall || had.stdcall) {
			l.refuse("a stdcall function called with two argument counts")
		}
		l.funcs[name] = &function{known: true, stdcall: stdcall, argTypes: types, varargs: varargs}
	}
	delete(l.reg, "ecx")
	delete(l.reg, "edx")
	l.width = map[string]int{}
	l.calls++
	text := fn + "(" + strings.Join(list, ", ") + ")"
	l.flag = flags{}
	if l.temps[l.calls] {
		t := fmt.Sprintf("t%d", l.calls)
		l.kept = append(l.kept, t)
		l.out = append(l.out, t+" = "+text+";")
		l.reg["eax"] = value{s: t}
		return
	}
	c := &call{l.calls, text}
	l.reg["eax"] = value{text, c}
	l.pend = c
}

func (l *lifter) arithmetic(i x86asm.Inst, ops []x86asm.Arg) {
	m := i.Op
	if m == x86asm.IMUL && len(ops) == 3 {
		opReg, _ := ops[0].(x86asm.Reg) // the decoder gives this operation this operand
		r, _ := l.name(opReg)
		a := l.src(i, ops[1])
		l.setReg(r, "("+a+" * "+l.src(i, ops[2])+")", nil)
		return
	}
	if m == x86asm.IMUL && len(ops) != 2 {
		l.refuse("a multiplication into edx:eax")
	}
	var reg, cur string
	if d, ok := ops[0].(x86asm.Reg); ok {
		reg, _ = l.name(d)
		cur = l.val(reg)
	} else {
		opMem, _ := ops[0].(x86asm.Mem) // the decoder gives this operation this operand
		cur = l.mem(opMem, i.MemBytes)
	}
	left := cur
	if m == x86asm.SHR {
		left = "(unsigned)" + cur
	}
	sym := binary[m]
	var rhs, statement, expr string
	switch m {
	case x86asm.INC, x86asm.DEC:
		step := map[x86asm.Op]string{x86asm.INC: "+", x86asm.DEC: "-"}[m]
		statement, expr = cur+step+step+";", "("+cur+" "+step+" 1)"
		if reg == "" {
			statement = "(" + cur + ")" + step + step + ";"
		}
	case x86asm.NEG, x86asm.NOT:
		op := map[x86asm.Op]string{x86asm.NEG: "-", x86asm.NOT: "~"}[m]
		statement, expr = cur+" = "+op+cur+";", "("+op+cur+")"
	default:
		rhs = l.src(i, ops[1])
		statement, expr = cur+" "+sym+"= "+rhs+";", "("+left+" "+sym+" "+rhs+")"
	}
	switch {
	case reg == "":
		l.flush()
		l.out = append(l.out, statement)
		l.flag = flags{set: true, zero: true, a: cur, b: "0"}
		return
	case isRegVar(reg):
		l.flush()
		if m == x86asm.SHR {
			statement = cur + " = " + expr + ";"
		}
		l.out = append(l.out, statement)
	default:
		l.reg[reg] = value{s: expr}
	}
	l.flag = flags{set: true, zero: true, a: l.val(reg), b: "0"}
}

func (l *lifter) render(retPop int) string {
	types := make([]string, l.params)
	for n := range types {
		types[n] = "int"
		if sizes := l.psize[n]; l.opt.Narrow && len(sizes) == 1 {
			for w := range sizes {
				if w < 4 {
					types[n] = typeOf[w]
					cast := fmt.Sprintf("*(%s *)&a%d", types[n], n)
					for k := range l.out {
						l.out[k] = strings.ReplaceAll(l.out[k], cast, fmt.Sprintf("a%d", n))
					}
				}
			}
		}
	}
	ret := "int"
	if l.opt.Void {
		ret = "void"
	} else if l.opt.Narrow && len(l.retw) == 1 {
		for w := range l.retw {
			ret = typeOf[w]
		}
	}
	self := fmt.Sprintf("fn_%08x", l.va)
	var b strings.Builder
	for _, name := range sorted(l.funcs) {
		f := l.funcs[name]
		if name == self {
			continue
		}
		if !f.known {
			fmt.Fprintf(&b, "extern int %s();\n", name)
			continue
		}
		conv, list := "__cdecl", strings.Join(f.argTypes, ", ")
		if f.varargs {
			list = "..."
		}
		if f.stdcall {
			conv = "__stdcall"
		}
		if list == "" {
			list = "void"
		}
		fmt.Fprintf(&b, "extern int %s %s(%s);\n", conv, name, list)
	}
	for _, name := range sorted(l.globs) {
		fmt.Fprintf(&b, "extern %s %s;\n", typeOf[l.globs[name].size], name)
	}
	conv := ""
	switch {
	case retPop > 0:
		conv = "__stdcall "
	case l.params > 0:
		conv = "__cdecl "
	}
	var params []string
	for n, t := range types {
		params = append(params, fmt.Sprintf("%s a%d", t, n))
	}
	if len(params) == 0 {
		params = []string{"void"}
	}
	fmt.Fprintf(&b, "%s %s%s(%s)\n{\n", ret, conv, self, strings.Join(params, ", "))
	offs := make([]int, 0, len(l.locals))
	for off := range l.locals {
		offs = append(offs, off)
	}
	sort.Ints(offs)
	prev := 0
	for _, off := range offs {
		size := l.locals[off]
		if room := off - prev; room > 4 && room > size { // the frame holds more here than one variable: a buffer
			fmt.Fprintf(&b, "    char b%d[%d];\n", off, room)
			name := fmt.Sprintf("v%d", off)
			for k := range l.out {
				l.out[k] = replaceWord(l.out[k], name, fmt.Sprintf("(*(%s *)b%d)", typeOf[size], off))
				l.out[k] = strings.ReplaceAll(l.out[k], fmt.Sprintf("(int)&(*(int *)b%d)", off), fmt.Sprintf("(int)b%d", off))
			}
		} else {
			fmt.Fprintf(&b, "    %s v%d;\n", typeOf[size], off)
		}
		prev = off
	}
	for _, t := range l.kept {
		fmt.Fprintf(&b, "    int %s;\n", t)
	}
	order := [][]string{regVars, {"esi", "edi", "ebx"}, {"edi", "esi", "ebx"}}[l.opt.Order%3]
	for _, r := range order {
		if l.used[r] {
			fmt.Fprintf(&b, "    int r_%s;\n", r)
		}
	}
	for _, line := range l.out {
		b.WriteString("    " + line + "\n")
	}
	b.WriteString("}\n")
	return b.String()
}

func sorted[V any](m map[string]V) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// replaceWord replaces name where no letter, digit or underscore touches it.
func replaceWord(s, name, with string) string {
	word := func(c byte) bool {
		return c == '_' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
	}
	var b strings.Builder
	for {
		at := strings.Index(s, name)
		if at < 0 {
			return b.String() + s
		}
		end := at + len(name)
		if (at == 0 || !word(s[at-1])) && (end == len(s) || !word(s[end])) {
			b.WriteString(s[:at] + with)
		} else {
			b.WriteString(s[:end])
		}
		s = s[end:]
	}
}

func once(code []byte, va uint32, img Image, opt Options, temps map[int]bool) (src Source, err error) {
	l := &lifter{
		img: img, opt: opt, temps: temps, va: va, index: map[uint32]int{}, reg: map[string]value{},
		width: map[string]int{}, psize: map[int]map[int]bool{}, locals: map[int]int{}, funcs: map[string]*function{},
		globs: map[string]*global{}, used: map[string]bool{}, saved: map[uint32][]map[string]value{},
		spent: map[*call]bool{}, retw: map[int]bool{},
	}
	defer func() {
		if p := recover(); p != nil {
			r, ok := p.(refusal)
			if !ok {
				panic(p)
			}
			err = r.err
		}
	}()
	l.decode(code)
	retPop := l.run()
	return Source{Text: l.render(retPop)}, nil
}

// Lift writes the candidate of one choice of options for code, the whole function at va.
func Lift(code []byte, va uint32, img Image, opt Options) (Source, error) {
	temps := map[int]bool{}
	for {
		src, err := once(code, va, img, opt, temps)
		var again reused
		if errors.As(err, &again) && !temps[again.call] {
			temps[again.call] = true
			continue
		}
		return src, err
	}
}

// Sources lists the distinct candidates of every choice of options, the likeliest first. It is empty when the function
// is refused.
func Sources(code []byte, va uint32, img Image, dialect Dialect) ([]Source, error) {
	var out []Source
	var first error
	seen := map[string]bool{}
	for _, void := range []bool{false, true} {
		for _, narrow := range []bool{true, false} {
			for order := range 3 {
				for _, uchar := range []bool{false, true} {
					for _, carry := range []bool{true, false} {
						s, err := Lift(code, va, img, Options{Void: void, Narrow: narrow, Order: order, UChar: uchar, Carry: carry, Dialect: dialect})
						if err != nil {
							if first == nil {
								first = err
							}
							continue
						}
						// The tidied spelling first: it is the one a person would write.
						for _, text := range []string{dialect.tidy(s.Text), s.Text} {
							if !seen[text] {
								seen[text] = true
								c := s
								c.Text = text
								out = append(out, c)
							}
						}
					}
				}
			}
		}
	}
	if len(out) == 0 {
		return nil, first
	}
	return out, nil
}
