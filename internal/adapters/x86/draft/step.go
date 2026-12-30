package draft

import (
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

func isRegister(a x86asm.Arg, n int) bool {
	r, ok := a.(x86asm.Reg)
	if !ok {
		return false
	}
	k, size, _, known := register(r)
	return known && size == 4 && k == n
}

var operators = map[x86asm.Op]string{x86asm.ADD: "+", x86asm.SUB: "-", x86asm.AND: "&", x86asm.OR: "|", x86asm.XOR: "^",
	x86asm.IMUL: "*", x86asm.SHL: "<<", x86asm.SHR: ">>u", x86asm.SAR: ">>"}

// step follows one instruction.
func (l *lifter) step(x *inst) {
	if l.fp != nil && (x.Op == x86asm.CALL || x.Op == x86asm.RET) {
		refuse("FLD")
	}
	x = widened(x)
	st := l.st
	if x.at < l.skip && x.at > l.entry {
		return
	}
	l.skip = 0
	if l.exceptionFrame(x) {
		return
	}
	if x.inline != nil {
		l.compareInLine(x)
		return
	}
	switch x.Op {
	case x86asm.FLD, x86asm.FSTP:
		l.float(x)
	case x86asm.FWAIT:
	case x86asm.NOP, x86asm.CLD:
	case x86asm.PUSH:
		l.push(x)
	case x86asm.POP:
		c := st.stack[st.esp]
		delete(st.stack, st.esp)
		st.esp += 4
		c.taken = false
		r, ok := x.Args[0].(x86asm.Reg)
		n, _, _, known := register(r)
		if !ok || !known {
			refuse("pop into %v", x.Args[0])
		}
		st.regs[n] = c
	case x86asm.ENTER: // push ebp; mov ebp,esp; sub esp,n
		size, sized := x.Args[0].(x86asm.Imm)
		level, leveled := x.Args[1].(x86asm.Imm)
		if !sized || !leveled || level != 0 {
			refuse("enter with a nesting level")
		}
		st.esp -= 4
		st.stack[st.esp] = st.regs[ebp]
		v := l.value(frame, 4)
		v.num = int64(st.esp)
		st.regs[ebp] = cell{v: v}
		st.esp -= int(size)
		if size > 0 && l.frame == 0 {
			l.frame = -st.esp
		}
	case x86asm.LEAVE:
		if v := st.regs[ebp].v; v == nil || v.kind != frame {
			refuse("leave without a frame")
		} else {
			st.esp = int(v.num)
		}
		st.regs[ebp] = st.stack[st.esp]
		st.esp += 4
	case x86asm.CALL:
		if x.rel {
			l.direct(x, x.to, false)
		} else {
			l.indirect(x)
		}
	case x86asm.MOV:
		l.move(x)
	case x86asm.MOVZX, x86asm.MOVSX:
		size := sizeOf(x, 1)
		v := l.read1(x, 1, size)
		if v.kind == load || v.kind == variable {
			l.signOf(v, x.Op == x86asm.MOVZX)
		}
		l.write(x, &value{kind: extend, size: sizeOf(x, 0), typ: &node{}, a: v, signed: x.Op == x86asm.MOVSX})
	case x86asm.LEA:
		l.lea(x)
	case x86asm.ADD, x86asm.SUB, x86asm.AND, x86asm.OR, x86asm.XOR, x86asm.IMUL:
		l.arithmetic(x)
	case x86asm.INC, x86asm.DEC:
		size := sizeOf(x, 0)
		a := l.read1(x, 0, size)
		op := "+"
		if x.Op == x86asm.DEC {
			op = "-"
		}
		v := bin(op, a, number(1, size))
		switch {
		case op == "+" && a.kind == unary && a.op == "-" && a.a.kind == compare: // 1 - (a != b)
			v = opposite(a.a)
		case op == "-" && a.kind == operation && a.op == "+" && a.a.kind == length && a.b.is(1):
			v = a.a
		}
		if _, reg := x.Args[0].(x86asm.Reg); reg && size == 2 {
			l.words = true
		}
		l.write(x, v)
		l.result(x, v)
	case x86asm.SHL, x86asm.SHR, x86asm.SAR:
		if x.half {
			v := bin("/", l.read1(x, 0, sizeOf(x, 0)), number(2, 4))
			l.write(x, v)
			l.st.flags = nil
			return
		}
		size := sizeOf(x, 0)
		a := l.read1(x, 0, size)
		var by *value
		if k, ok := x.Args[1].(x86asm.Imm); ok {
			by = number(int64(k)&31, 4)
		} else {
			by = l.read1(x, 1, 1)
		}
		v := bin(operators[x.Op], a, by)
		if d := halved(a, by); d != nil && x.Op == x86asm.SAR {
			v = d
		}
		if q := quotient(x.Op, a, by); q != nil {
			v = q
		}
		l.write(x, v)
		l.result(x, v)
	case x86asm.NEG, x86asm.NOT:
		size := sizeOf(x, 0)
		a := l.read1(x, 0, size)
		op := "-"
		if x.Op == x86asm.NOT {
			op = "~"
			if a.kind == scan { // the end of strlen: ecx = ~ecx
				l.strings = true
				st.regs[ecx] = cell{v: bin("+", &value{kind: length, size: 4, typ: &node{}, a: a.a, epoch: st.epoch, id: x.at}, number(1, 4))}
				st.flags = nil
				return
			}
		}
		v := &value{kind: unary, size: size, typ: &node{}, op: op, a: a}
		if op == "-" && a.kind == unary && a.op == "-" && a.a.kind == compare {
			v = a.a
		}
		l.write(x, v)
		st.flags = nil
		if op == "-" {
			st.flags = &flagState{kind: "neg", a: a}
		}
	case x86asm.SBB:
		l.borrow(x)
	case x86asm.CMP:
		size := max(sizeOf(x, 0), 1)
		st.flags = &flagState{kind: "cmp", a: l.read1(x, 0, size), b: l.read1(x, 1, size)}
	case x86asm.TEST:
		size := max(sizeOf(x, 0), 1)
		if v := l.bit(x); v != nil {
			st.flags = &flagState{kind: "test", a: v, b: number(0, 1)}
			return
		}
		a := l.read1(x, 0, size)
		if x.Args[0] == x.Args[1] {
			st.flags = &flagState{kind: "test", a: a, b: number(0, size)}
			return
		}
		if v := l.wide(x); v != nil {
			st.flags = &flagState{kind: "test", a: v, b: number(0, 4)}
			return
		}
		st.flags = &flagState{kind: "test", a: bin("&", a, l.read1(x, 1, size)), b: number(0, size)}
	case x86asm.CDQ:
		st.regs[edx] = cell{v: bin(">>", l.get(eax, 4, false), number(31, 4))}
	case x86asm.DIV, x86asm.IDIV, x86asm.MUL:
		l.divide(x)
	case x86asm.MOVSB, x86asm.MOVSW, x86asm.MOVSD, x86asm.STOSB, x86asm.STOSW, x86asm.STOSD, x86asm.SCASB, x86asm.CMPSB, x86asm.CMPSD:
		l.block(x)
	case x86asm.XCHG:
		if a, ok := x.Args[0].(x86asm.Reg); ok && x.Args[0] == x.Args[1] && a != 0 {
			return
		}
		a, aok := x.Args[0].(x86asm.Reg)
		b, bok := x.Args[1].(x86asm.Reg)
		if !aok || !bok {
			refuse("an exchange with memory")
		}
		m, sm, _, mok := register(a)
		n, sn, _, nok := register(b)
		if !mok || !nok || sm != 4 || sn != 4 {
			refuse("an exchange of parts of registers")
		}
		st.regs[m], st.regs[n] = st.regs[n], st.regs[m]
	default:
		if op := setConditions[x.Op]; op != "" {
			f := st.flags
			if f == nil || f.kind == "neg" {
				f = &flagState{kind: "test", a: l.gap("flags", "flags of an instruction that is not followed"), b: number(0, 4)}
			}
			l.compared(f, op)
			c := &value{kind: compare, size: 1, typ: &node{}, op: strings.TrimSuffix(op, "0"), a: f.a, b: f.b}
			l.write(x, c)
			st.flags = f
			return
		}
		l.unread(x)
	}
}

// unread goes past an instruction that the reader does not know: what it writes has no value any more. The carry of a 64-bit
// addition is left out.
func (l *lifter) unread(x *inst) {
	v := l.gap(fmt.Sprintf("i%x", x.at), "%s", x.Op)
	size := 0
	if r, ok := x.Args[0].(x86asm.Reg); ok {
		if n, s, _, ok := register(r); ok && n != esp {
			size = s
		}
	}
	if x.Op == x86asm.ADC || x.Op == x86asm.SBB {
		op := "+"
		if x.Op == x86asm.SBB {
			op = "-"
		}
		size = sizeOf(x, 0)
		v = bin(op, l.read1(x, 0, size), l.read1(x, 1, size))
		l.write(x, v)
		l.result(x, v)
		return
	}
	l.st.flags = nil
	if size > 0 {
		l.write(x, resized(v, size))
	}
}

func opposite(c *value) *value {
	n := *c
	n.id = 0
	n.op = map[string]string{"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">", "<u": ">=u", ">=u": "<u", ">u": "<=u", "<=u": ">u"}[c.op]
	return &n
}

// halved sees a signed division by a power of two: (a - (a >> 31)) >> 1 and (a + ((a >> 31) & 3)) >> 2.
func halved(a, by *value) *value {
	sign := func(v *value) bool { return v.kind == operation && v.op == ">>" && v.b.is(31) }
	if a.kind != operation || by.kind != constant {
		return nil
	}
	if a.op == "-" && by.is(1) && sign(a.b) || a.op == "+" && a.b.kind == operation && a.b.op == "&" && sign(a.b.a) {
		return bin("/", a.a, number(1<<by.num, 4))
	}
	return nil
}

// result sets the flags that an operation leaves: its result against zero.
func (l *lifter) result(x *inst, v *value) {
	l.st.flags = nil
	if r, ok := x.Args[0].(x86asm.Reg); ok {
		n, size, high, _ := register(r)
		v = l.get(n, size, high)
		l.st.flags = &flagState{kind: "test", a: v, b: number(0, size)}
	} else if m, ok := x.Args[0].(x86asm.Mem); ok {
		l.st.flags = &flagState{kind: "test", a: l.load(m, v.size), b: number(0, v.size)}
	}
}

func (l *lifter) push(x *inst) {
	st := l.st
	var c cell
	if r, ok := x.Args[0].(x86asm.Reg); ok {
		n, _, _, _ := register(r)
		if n == esp {
			refuse("the stack pointer is pushed")
		}
		c = st.regs[n]
		if c.v == nil && c.low == nil {
			c = cell{v: &value{kind: saved, size: 4, typ: &node{}, num: int64(n)}}
		}
	} else {
		v := l.read1(x, 0, 4)
		if v.kind != constant {
			v = l.define(v, x)
		}
		c = cell{v: v}
	}
	// The incoming ecx pushed straight before a call is an argument of it, not room for a local.
	handed := c.v != nil && c.v.kind == saved && c.v.num == ecx && l.p.callAt(x.next)
	if handed {
		c = cell{v: l.get(ecx, 4, false)}
	}
	st.esp -= 4
	st.stack[st.esp] = c
	if c.v != nil && c.v.kind == saved && c.v.num == ecx && st.esp >= -8 && l.frame == 0 {
		l.frame, l.reserved = -st.esp, x.at // push ecx makes room for one local
	} else if c.v != nil && c.v.kind == saved && c.v.num == ecx && l.reserved != 0 && x.at == l.reserved+1 &&
		l.frame == -st.esp-4 {
		l.frame, l.reserved = -st.esp, x.at // each push ecx straight after it makes room for one more
	}
	// Straight after "push ebp; mov ebp,esp" a push of ecx makes room for a local, whatever ecx holds.
	base := st.regs[ebp].v
	framed := x.at == l.entry+3 && base != nil && base.kind == frame && base.num == -4
	// So does one that ends the prologue of a function with an exception frame: the record is twelve bytes and the
	// local lies under it.
	chained := l.stateSlot < 0 && st.esp == l.stateSlot-12
	if l.frame == 0 && !handed && isRegister(x.Args[0], ecx) && (framed || chained || l.room && x.at == l.entry) {
		l.frame, l.reserved = -st.esp, x.at
		// After an exception frame the push only makes room: the compiler stores what it keeps there again.
		if _, ok := l.loc(st.esp); !ok && !chained && c.v != nil && c.v.kind != saved {
			w := l.slot(st.esp, 4)
			join(w.typ, c.v.typ)
			l.emit(&stmt{kind: assignTo, to: w, v: l.use(c.v)})
		}
	}
}

func (l *lifter) move(x *inst) {
	st := l.st
	dst, toReg := x.Args[0].(x86asm.Reg)
	src, fromReg := x.Args[1].(x86asm.Reg)
	size := sizeOf(x, 0)
	if fromReg && size == 4 {
		n, _, _, ok := register(src)
		if !ok {
			refuse("register %s", src)
		}
		if n == esp {
			v := l.value(frame, 4)
			v.num = int64(st.esp)
			l.write(x, v)
			return
		}
		if toReg {
			k, _, _, ok := register(dst)
			if !ok {
				refuse("register %s", dst)
			}
			if k == esp {
				v := st.regs[n].v
				if v == nil || v.kind != frame {
					refuse("the stack pointer is loaded")
				}
				st.esp = int(v.num)
				return
			}
			st.regs[k] = st.regs[n]
			return
		}
	}
	v := l.read1(x, 1, size)
	if fromReg && toReg {
		n, _, high, _ := register(dst)
		l.put(n, v, high)
		return
	}
	l.write(x, v)
}

// signOf remembers that a member, a global or a variable is signed or unsigned.
func (l *lifter) signOf(v *value, unsigned bool) {
	if v.kind == variable {
		l.signs[v.num] = l.signs[v.num] || !unsigned
		if v = v.a; v == nil {
			return
		}
	}
	if v.op == "raw" {
		return
	}
	if v.a == nil {
		if g := l.globals[uint32(v.num)]; g != nil { //nolint:gosec // G115: an address
			g.unsigned, g.signed = g.unsigned || unsigned, g.signed || !unsigned
		}
	} else if v.b == nil {
		if f := v.a.typ.find().fields[int(v.num)]; f != nil {
			f.unsigned, f.signed = f.unsigned || unsigned, f.signed || !unsigned
		}
	}
}

func (l *lifter) lea(x *inst) {
	m, ok := x.Args[1].(x86asm.Mem)
	if !ok {
		refuse("lea of a register")
	}
	if isRegister(x.Args[0], esp) {
		q := l.place(m)
		if !q.stack {
			refuse("the stack pointer is loaded")
		}
		l.st.esp = int(q.off)
		return
	}
	q := l.place(m)
	if q.stack {
		l.takeAddress(int(q.off))
		v := l.value(frame, 4)
		v.num = q.off
		if q.off < 0 {
			v.typ = l.locType(int(q.off))
		}
		l.write(x, v)
		return
	}
	if q.base == nil {
		v := l.address(uint32(q.off)) //nolint:gosec // G115: an address
		if q.index != nil {
			v = bin("+", scaled(q.index, q.scale), v)
		}
		l.write(x, v)
		return
	}
	var v *value
	switch {
	case q.index == nil && q.off == 0:
		v = q.base
	case q.index == nil:
		v = bin("+", q.base, number(q.off, 4))
	case q.index == q.base && q.off == 0:
		v = bin("*", q.base, number(int64(q.scale+1), 4))
	default:
		v = bin("+", q.base, scaled(q.index, q.scale))
		if q.off != 0 {
			v = bin("+", v, number(q.off, 4))
		}
	}
	l.write(x, v)
}

func (l *lifter) arithmetic(x *inst) {
	st := l.st
	k, constant2 := x.Args[1].(x86asm.Imm)
	if isRegister(x.Args[0], esp) {
		if !constant2 || x.Op != x86asm.ADD && x.Op != x86asm.SUB {
			refuse("%s of the stack pointer", x.Op)
		}
		n := int(k)
		if x.Op == x86asm.SUB {
			n = -n
		}
		st.esp += n
		if n < 0 && l.frame == 0 {
			l.frame = -st.esp
		}
		return
	}
	size := sizeOf(x, 0)
	if x.Args[0] == x.Args[1] && (x.Op == x86asm.XOR || x.Op == x86asm.SUB) {
		if r, ok := x.Args[0].(x86asm.Reg); ok {
			n, _, high, _ := register(r)
			v := number(0, size)
			l.put(n, v, high)
			st.flags = &flagState{kind: "test", a: v, b: number(0, size)}
			return
		}
	}
	if x.Op == x86asm.OR && constant2 && int32(k) == -1 && size == 4 { //nolint:gosec // G115: a 32-bit immediate
		l.write(x, number(-1, 4))
		return
	}
	if x.Op == x86asm.IMUL && x.Args[1] == nil {
		if l.p.highDead(x) {
			l.divide(x) // the low half is the int product
		} else {
			l.reciprocal(x)
		}
		return
	}
	if x.Op == x86asm.IMUL && x.Args[2] != nil {
		v := bin("*", l.read1(x, 1, size), l.read1(x, 2, size))
		l.write(x, v)
		st.flags = nil
		return
	}
	if x.Op == x86asm.AND && size == 4 && constant2 && (k == 0xff || k == 0xffff) {
		// and eax,0xff behind a byte written into al
		if r, ok := x.Args[0].(x86asm.Reg); ok {
			n, _, _, _ := register(r)
			if c := st.regs[n]; c.low != nil && (c.low.size == 1) == (k == 0xff) {
				v := &value{kind: extend, size: 4, typ: &node{}, a: c.low}
				l.write(x, v)
				l.result(x, v)
				return
			}
		}
	}
	if v := l.bit(x); v != nil {
		if size == 4 {
			v = &value{kind: extend, size: 4, typ: &node{}, a: v}
		}
		l.write(x, v)
		l.result(x, v)
		return
	}
	if v := l.wide(x); v != nil {
		r, _ := x.Args[0].(x86asm.Reg)
		n, _, _, _ := register(r)
		l.put(n, l.define(v, x), false)
		st.flags = nil // of the byte alone
		return
	}
	a, b := l.read1(x, 0, size), l.read1(x, 1, size)
	if v := quotient(x.Op, a, b); v != nil {
		l.write(x, v)
		l.result(x, v)
		return
	}
	v := bin(operators[x.Op], a, b)
	if x.Op == x86asm.AND && size == 4 { // c ? p : 0 is a pointer when p is
		if maskOf(a) != nil {
			join(v.typ, b.typ)
		} else if maskOf(b) != nil {
			join(v.typ, a.typ)
		}
	}
	l.write(x, v)
	l.result(x, v)
}

// reciprocal follows the one-operand imul of a division by a constant: eax holds 2^(32+s)/d, and edx gets the high half of
// its product with the dividend. Any other long multiplication is refused.
func (l *lifter) reciprocal(x *inst) {
	m := l.get(eax, 4, false)
	if m.kind != constant {
		refuse("a long multiplication")
	}
	high := bin(highProduct, l.read1(x, 0, 4), m)
	l.st.regs[eax], l.st.regs[edx] = cell{}, cell{v: high} // the low half is not used
	l.st.flags = nil
}

// quotient takes the steps that follow reciprocal: the addition of the dividend when the constant does not fit in 31 bits,
// the shift, and the addition of the sign, which makes the value the quotient. num counts the shift and scale records the
// addition.
func quotient(op x86asm.Op, a, b *value) *value {
	same := func(p, q *value) bool {
		return p.kind == operation && q.kind == operation && p.op == highProduct && q.op == highProduct && p.a == q.a && p.b == q.b && p.num == q.num
	}
	sign := func(v, of *value) bool { return v.kind == operation && v.op == ">>u" && v.b.is(31) && same(v.a, of) }
	high := a.kind == operation && a.op == highProduct
	switch {
	case op == x86asm.ADD && high && a.num == 0 && a.scale == 0 && b == a.a:
		n := *a
		n.scale = 1
		return &n
	case op == x86asm.SAR && high && a.num == 0 && b.kind == constant:
		n := *a
		n.num = b.num
		return &n
	case op == x86asm.ADD && sign(b, a):
		return divided(a)
	case op == x86asm.ADD && sign(a, b):
		return divided(b)
	}
	return nil
}

// divided is the division that a finished reciprocal stands for.
func divided(h *value) *value {
	m := uint64(h.b.num) & 0xffffffff //nolint:gosec // G115: the low 32 bits are wanted
	if m == 0 {
		refuse("a long multiplication")
	}
	scale := uint64(1) << uint(32+h.num) //nolint:gosec // G115: a shift count; one past 63 gives 0 and is refused below
	d := (scale + m - 1) / m
	if d < 2 || d > 0x7fffffff {
		refuse("a long multiplication")
	}
	if (scale+d-1)/d&0xffffffff != m { // the compiler's multiplier for d must be this one
		refuse("a long multiplication")
	}
	return bin("/", h.a, number(int64(d), 4))
}

// bit sees one bit of a word made a bool: the word shifted down and then "test cl,1" or "and cl,1". For any other test of a bit
// Visual C++ has "test byte ptr [eax],80h", so the shift says that the source had a bool there, mostly the result of an
// inline function.
func (l *lifter) bit(x *inst) *value {
	r, ok := x.Args[0].(x86asm.Reg)
	k, constant2 := x.Args[1].(x86asm.Imm)
	if !ok || !constant2 || k != 1 || x.Op != x86asm.TEST && x.Op != x86asm.AND {
		return nil
	}
	n, size, high, ok := register(r)
	if !ok || high || size == 2 || n == esp {
		return nil
	}
	c := l.st.regs[n]
	v := c.low
	if v == nil {
		v = c.v
	}
	if v == nil || size == 4 && v.size != 1 || v.kind != operation || v.op != ">>u" && v.op != ">>" || v.b.kind != constant {
		return nil
	}
	a := v.a
	for a.kind == extend || a.kind == truncate {
		a = a.a
	}
	if v.b.num >= int64(8*a.size) || a.kind == constant {
		return nil
	}
	return &value{kind: truth, size: 1, typ: &node{}, op: v.op, a: a, num: v.b.num}
}

// wide sees the short form of a 32-bit operation with a constant: or al,0x80 is what the compiler writes for eax |= 0x80.
// It is one when the register holds a whole value and no byte was written into it since.
func (l *lifter) wide(x *inst) *value {
	r, ok := x.Args[0].(x86asm.Reg)
	k, constant2 := x.Args[1].(x86asm.Imm)
	if !ok || !constant2 || x.Op != x86asm.OR && x.Op != x86asm.AND && x.Op != x86asm.XOR && x.Op != x86asm.TEST {
		return nil
	}
	n, size, high, _ := register(r)
	c := l.st.regs[n]
	if size != 1 || c.low != nil || c.v == nil || c.v.kind == saved || c.v.kind == invoke && l.bytes[c.v.id] {
		return nil
	}
	mask := int64(k) & 0xff
	if x.Op == x86asm.AND && !high && mask < 0x80 {
		return nil // it would clear everything above the byte's low bits: "flag &= x & 1" of a byte, not of an int
	}
	if high {
		mask <<= 8
	}
	switch {
	case x.Op == x86asm.TEST:
		return bin("&", c.v, number(mask, 4))
	case x.Op == x86asm.AND && high:
		mask |= 0xffff00ff
	case x.Op == x86asm.AND:
		mask |= 0xffffff00
	}
	return bin(operators[x.Op], c.v, number(mask, 4))
}

// borrow follows sbb: the idioms that turn a comparison into a mask or into one less.
func (l *lifter) borrow(x *inst) {
	f := l.st.flags
	if f == nil {
		if x.Args[0] != x.Args[1] {
			if !l.o.Rough {
				refuse("sbb behind flags that are not followed")
			}
			l.unread(x)
			return
		}
		f = &flagState{kind: "neg", a: l.gap("flags", "sbb behind flags that are not followed")}
	}
	var c *value
	switch f.kind {
	case "neg":
		c = &value{kind: compare, size: 4, typ: &node{}, op: "!=", a: f.a, b: number(0, f.a.size)}
	case "cmp":
		c = &value{kind: compare, size: 4, typ: &node{}, op: "<u", a: f.a, b: f.b}
	default:
		if x.Args[0] != x.Args[1] {
			if !l.o.Rough {
				refuse("sbb behind a test")
			}
			l.unread(x)
			return
		}
		c = &value{kind: compare, size: 4, typ: &node{}, op: "<", a: l.gap("flags", "sbb behind a test"), b: number(0, 4)}
	}
	var v *value
	if x.Args[0] == x.Args[1] {
		v = &value{kind: unary, size: 4, typ: &node{}, op: "-", a: c}
	} else {
		k, ok := x.Args[1].(x86asm.Imm)
		if !ok || k != 0 && k != -1 {
			if !l.o.Rough {
				refuse("sbb")
			}
			l.unread(x)
			return
		}
		v = l.read1(x, 0, 4)
		if k == -1 {
			v = bin("+", v, number(1, 4))
		}
		v = bin("-", v, c)
	}
	l.write(x, v)
	l.st.flags = nil
}

func (l *lifter) divide(x *inst) {
	if sizeOf(x, 0) != 4 {
		refuse("%s of a byte", x.Op)
	}
	st := l.st
	a, b := l.get(eax, 4, false), l.read1(x, 0, 4)
	u := "u"
	if x.Op == x86asm.IDIV {
		u = ""
	}
	if x.Op == x86asm.MUL || x.Op == x86asm.IMUL {
		v := bin("*", a, b)
		v.id = x.at
		st.regs[eax], st.regs[edx] = cell{v: l.define(v, x)}, cell{}
	} else {
		q, r := bin("/"+u, a, b), bin("%"+u, a, b)
		st.regs[eax], st.regs[edx] = cell{v: l.define(q, x)}, cell{v: r}
	}
	st.flags = nil
}

// block follows the string instructions: memcpy, strcpy, memset and strlen as the compiler writes them in line.
func (l *lifter) block(x *inst) {
	st := l.st
	if x.Op == x86asm.SCASB {
		if x.rep != 0xf2 || !st.regs[ecx].v.is(-1) || !st.regs[eax].v.is(0) && !st.regs[eax].low.is(0) || st.regs[edi].v == nil {
			st.regs[ecx] = cell{v: l.gap("scan", "a scan that is no strlen")}
			st.regs[edi], st.flags = cell{}, nil
			return
		}
		st.regs[ecx] = cell{v: &value{kind: scan, size: 4, typ: &node{}, a: st.regs[edi].v}}
		st.regs[edi], st.flags = cell{}, nil
		return
	}
	if x.Op == x86asm.CMPSB || x.Op == x86asm.CMPSD {
		l.compareBlocks(x)
		return
	}
	copies := x.Op == x86asm.MOVSB || x.Op == x86asm.MOVSW || x.Op == x86asm.MOVSD
	words := x.Op == x86asm.MOVSD || x.Op == x86asm.STOSD
	from := eax
	if copies {
		from = esi
	}
	n, dst, src := st.regs[ecx].v, st.regs[edi].v, st.regs[from].v
	if src == nil {
		src = l.gap(fmt.Sprintf("r%d", from), "%s without its registers", x.Op)
	}
	if dst == nil {
		dst = l.gap(fmt.Sprintf("r%d", edi), "%s without its registers", x.Op)
	}
	if x.rep == 0 { // a short structure, one word at a time
		k := int64(l.run(x))
		l.strings = true
		c := &value{kind: library, size: 4, typ: &node{}, op: "memset", args: []*value{l.use(dst), l.use(src), number(k, 4)}}
		if copies {
			c.op = structCopy // a structure assigned whole
			st.regs[esi] = cell{v: bin("+", src, number(k, 4))}
		}
		l.emit(&stmt{kind: perform, v: c})
		st.epoch++
		st.regs[edi] = cell{v: bin("+", dst, number(k, 4))}
		return
	}
	if n == nil {
		n = l.gap(fmt.Sprintf("r%d", ecx), "%s without its registers", x.Op)
	}
	if words && n.kind == operation && n.op == ">>u" && n.b.is(2) {
		l.half, l.halfDst, l.halfSrc = n.a, dst, src
		st.regs[ecx] = cell{v: number(0, 4)}
		return
	}
	switch {
	case !words && l.half != nil:
		n, dst, src = l.half, l.halfDst, l.halfSrc
		l.half = nil
	case words && n.kind == constant:
		n = number(4*n.num+int64(l.run(x)), 4)
	case words:
		n = bin("*", n, number(4, 4))
	}
	l.strings = true
	c := &value{kind: library, size: 4, typ: &node{}, op: "memset"}
	switch {
	case copies && n.kind == operation && n.op == "+" && n.a.kind == length && n.b.is(1):
		c.op, c.args = "strcpy", []*value{l.use(dst), l.use(src)}
	case copies:
		c.op, c.args = "memcpy", []*value{l.use(dst), l.use(src), l.use(n)}
	default:
		if src.kind != constant {
			if !l.o.Rough {
				refuse("memset with a value that is not constant")
			}
			c.args = []*value{l.use(dst), l.use(src), l.use(n)}
			break
		}
		c.args = []*value{l.use(dst), number(src.num&0xff, 4), l.use(n)}
	}
	l.emit(&stmt{kind: perform, v: c})
	st.epoch++
	st.regs[ecx], st.regs[edi] = cell{}, cell{}
	if copies {
		st.regs[esi] = cell{}
	}
	st.flags = nil
}

// run counts the bytes that x and the string instructions of its kind behind it move, those without a count: a copy of 14 bytes
// ends in movsd, movsd, movsd, movsw. They are read together.
func (l *lifter) run(x *inst) int {
	width := func(y *inst) int {
		switch y.Op {
		case x86asm.MOVSB, x86asm.STOSB:
			return 1
		case x86asm.MOVSW, x86asm.STOSW:
			return 2
		case x86asm.MOVSD, x86asm.STOSD:
			return 4
		}
		return 0
	}
	copies := func(y *inst) bool { return y.Op == x86asm.MOVSB || y.Op == x86asm.MOVSW || y.Op == x86asm.MOVSD }
	n := 0
	if x.rep == 0 {
		n = width(x)
	}
	at := x.next
	for y := l.p.inst(at); y != nil && y.rep == 0 && width(y) > 0 && copies(y) == copies(x); y = l.p.inst(at) {
		n += width(y)
		at = y.next
	}
	l.skip = at
	return n
}

// compareInLine makes the value of a strcmp or memcmp that was written in line.
func (l *lifter) compareInLine(x *inst) {
	c, st := x.inline, l.st
	a, b := l.get(c.a, 4, false), l.get(c.b, 4, false)
	v := &value{kind: library, size: 4, typ: &node{}, op: c.name, args: []*value{l.use(a), l.use(b)}}
	if c.name != "strcmp" {
		n := l.get(ecx, 4, false)
		if c.name == "memcmp4" {
			if v.op = "memcmp"; n.kind == constant {
				n = number(4*n.num, 4)
			} else {
				n = bin("*", n, number(4, 4))
			}
		}
		v.args = append(v.args, l.use(n))
	}
	l.strings = true
	for r := 0; r < registers; r++ {
		if c.writes.has(r) {
			st.regs[r] = cell{}
		}
	}
	st.flags = nil
	st.regs[c.result] = cell{v: l.define(v, x)}
}

// compareBlocks follows repe cmpsb: memcmp in line, whose flags the code behind it uses.
func (l *lifter) compareBlocks(x *inst) {
	st := l.st
	n, a, b := st.regs[ecx].v, st.regs[esi].v, st.regs[edi].v
	if x.rep != 0xf3 || n == nil || a == nil || b == nil {
		l.gap("block", "%s", x.Op)
		st.regs[ecx], st.regs[esi], st.regs[edi], st.flags = cell{}, cell{}, cell{}, nil
		return
	}
	if x.Op == x86asm.CMPSD {
		if n.kind == constant {
			n = number(4*n.num, 4)
		} else {
			n = bin("*", n, number(4, 4))
		}
	}
	l.strings = true
	c := &value{kind: library, size: 4, typ: &node{}, op: "memcmp", args: []*value{l.use(a), l.use(b), l.use(n)}}
	st.regs[ecx], st.regs[esi], st.regs[edi] = cell{}, cell{}, cell{}
	st.flags = &flagState{kind: "cmp", a: c, b: number(0, 4)}
}

// ---- calls

// ends reports whether the instruction at is the one that leaves the frame.
func (l *lifter) ends(at uint32) bool {
	y := l.p.inst(at)
	return y != nil && y.Op == x86asm.LEAVE
}

// cleanup is how many arguments the caller takes off the stack behind the call x, or -1.
func (l *lifter) cleanup(x *inst) int {
	at := x.next
	for i := 0; i < 4; i++ {
		y := l.p.inst(at)
		if y == nil || y.last() || y.Op == x86asm.CALL || y.Op == x86asm.PUSH {
			break
		}
		if y.Op == x86asm.ADD && isRegister(y.Args[0], esp) {
			if k, ok := y.Args[1].(x86asm.Imm); ok {
				return int(k) / 4
			}
		}
		if y.Op == x86asm.POP && isRegister(y.Args[0], ecx) {
			n := 0 // /O1 takes one argument off with each pop ecx
			for ; y != nil && y.Op == x86asm.POP && isRegister(y.Args[0], ecx); y = l.p.inst(y.next) {
				n++
			}
			return n
		}
		at = y.next
	}
	return -1
}

// waiting counts the values on top of the stack that were pushed for a call and that no call has had yet.
func (l *lifter) waiting() int {
	n := 0
	for {
		c, ok := l.st.stack[l.st.esp+4*n]
		if !ok || c.taken || c.v != nil && c.v.kind == saved {
			return n
		}
		n++
	}
}

// take marks n arguments as had, or forgets them when the callee took them off the stack.
func (l *lifter) take(n int, popped bool) {
	for k := 0; k < n; k++ {
		at := l.st.esp + 4*k
		if popped {
			at -= 4 * n // the callee has moved the stack pointer past them
			delete(l.st.stack, at)
			continue
		}
		if c, ok := l.st.stack[at]; ok {
			c.taken = true
			l.st.stack[at] = c
		}
	}
}

func (l *lifter) pushed(n int) []*value {
	st := l.st
	var args []*value
	for k := 0; k < n; k++ {
		c, ok := st.stack[st.esp+4*k]
		v := c.v
		if c.low != nil {
			v = c.low
		}
		if !ok || v == nil {
			v = l.gap(fmt.Sprintf("s%d", st.esp+4*k), "an argument is not on the stack")
		}
		args = append(args, l.use(v))
	}
	return wide64(args)
}

// wide64 joins two words that are one __int64 argument: an int and, above it, the word that cdq made of its sign.
func wide64(args []*value) []*value {
	var out []*value
	for i := 0; i < len(args); i++ {
		if i+1 < len(args) {
			if h := args[i+1]; h.kind == operation && h.op == ">>" && h.b.is(31) && same(h.a, args[i]) {
				out = append(out, &value{kind: extend, size: 8, typ: &node{}, a: args[i], signed: true})
				i++
				continue
			}
		}
		out = append(out, args[i])
	}
	return out
}

// direct follows a call of a function of the program, or a jump to one that ends this function.
func (l *lifter) direct(x *inst, to uint32, tail bool) {
	sh := l.p.calls[to]
	if sh == nil {
		refuse("a call of an unknown function")
	}
	c := &callee{address: to}
	st := l.st
	var args []*value
	inRegister := func(r int) bool {
		q := st.regs[r]
		if q.low != nil {
			args = append(args, l.use(q.low))
			return true
		}
		if q.v == nil || q.v.kind == saved {
			return false
		}
		args = append(args, l.use(q.v))
		return true
	}
	stack := max(sh.pops, 0) / 4
	stubPops := false // a stub that nobody cleans up after takes its arguments itself
	if l.p.fastcall {
		if sh.ecx || sh.edx || stack > 0 {
			// A second argument that is not set was read wrongly out of the callee, unless more follow on the stack.
			if (inRegister(ecx) || stack > 0) && (sh.edx || stack > 0) && !inRegister(edx) && stack > 0 {
				args = append(args, l.gap("r2", "an argument is not set"))
			}
		}
	} else {
		if sh.ecx && (stack > 0 || sh.stack == 0) {
			if !inRegister(ecx) {
				args = append(args, l.gap("r1", "an object is not set"))
			}
			c.method = true
		} else {
			c.std = stack > 0
		}
		if sh.stub && !tail && l.cleanup(x) < 0 {
			stack = l.waiting()
			stubPops, c.std = stack > 0, stack > 0
		} else if stack == 0 && !c.method {
			if tail {
				stack = sh.stack
			} else if n := l.cleanup(x); n >= 0 {
				stack = min(n, l.waiting())
			} else if l.ends(x.next) {
				// The path ends here and the frame takes everything off, so all that waits is this call's: a callee
				// with a variable number of arguments reads fewer by name than it is given.
				stack = l.waiting()
			} else {
				// Nobody cleans up here, so what was pushed can also be waiting for a later call.
				stack = min(sh.stack, l.waiting())
			}
		}
	}
	at := st.esp
	if tail { // its arguments are where this function's are, above the return address
		st.esp += 4
		for k := 0; k < stack; k++ {
			if p := l.argument(int64(st.esp + 4*k)); p != nil {
				if _, ok := st.stack[st.esp+4*k]; !ok {
					st.stack[st.esp+4*k] = cell{v: p}
				}
			}
		}
	}
	onStack := l.pushed(stack)
	if n := len(args); l.p.fastcall && n == 2 && !sh.edx && stack == 2 && len(onStack) == 1 {
		args = args[:1] // an __int64 goes on the stack, and edx holds what is left of making it
	}
	args = append(args, onStack...)
	st.esp = at
	if !tail {
		st.esp += max(sh.pops, 0)
	}
	if stubPops {
		st.esp += 4 * stack
	}
	l.take(stack, sh.pops > 0 || stubPops)
	l.finish(x, fmt.Sprintf("%x", to), c, args)
}

// slotOf sees a call of a virtual method: the function is read from a table that the object in ecx begins with.
func (l *lifter) slotOf(to *value) (int, bool) {
	object := l.st.regs[ecx].v
	if l.p.fastcall || object == nil || object.kind == saved || to.kind != load || to.a == nil || to.b != nil || to.op == "raw" || to.num < 0 || to.num%4 != 0 {
		return 0, false
	}
	table := to.a
	if table.kind == variable && table.a != nil {
		table = table.a
	}
	if table.kind != load || table.a == nil || table.b != nil || table.op == "raw" || table.num != 0 || !same(table.a, object) {
		return 0, false
	}
	return int(to.num / 4), true
}

// callVirtual follows the call of the method at a slot. The method pops its arguments, and nothing says how many it has: they are
// those that wait, but for the ones that the next call needs beside its own.
func (l *lifter) callVirtual(x *inst, slot int) {
	n := max(0, l.waiting()-l.owed(x.next))
	args := append([]*value{l.use(l.st.regs[ecx].v)}, l.pushed(n)...)
	l.st.esp += 4 * n
	l.take(n, true)
	l.finish(x, "", &callee{method: true, virtual: true, slot: slot}, args)
}

// owed is how many arguments of the next call were pushed before at.
func (l *lifter) owed(at uint32) int {
	pushes := 0
	for y := l.p.inst(at); y != nil && !y.last() && conditions[y.Op] == ""; y = l.p.inst(y.next) {
		switch y.Op {
		case x86asm.PUSH:
			pushes++
		case x86asm.POP:
			return 0
		case x86asm.CALL:
			need := l.cleanup(y)
			if sh := l.p.calls[y.to]; need < 0 && sh != nil {
				if need = max(sh.pops, 0) / 4; need == 0 {
					need = sh.stack
				}
			}
			// An imported member says in its name how many arguments it takes.
			if n, ok := l.memberNeed(y); ok {
				need = n
			}
			return max(0, need-pushes)
		}
	}
	return 0
}

// memberNeed is the number of arguments of the imported member function that x calls through its slot.
func (l *lifter) memberNeed(x *inst) (int, bool) {
	m, ok := x.Args[0].(x86asm.Mem)
	if !ok || m.Base != 0 || m.Index != 0 {
		return 0, false
	}
	found, ok := parseMember(l.p.imports[uint32(m.Disp)]) //nolint:gosec // G115: an address
	if !ok {
		return 0, false
	}
	return len(found.params), true
}

// owedMember is owed when the next call is of an imported member, whose name says how many arguments it takes; a
// call that only shares its cleanup with a later one says nothing.
func (l *lifter) owedMember(at uint32) int {
	for y := l.p.inst(at); y != nil && !y.last() && conditions[y.Op] == ""; y = l.p.inst(y.next) {
		if y.Op == x86asm.CALL {
			if _, ok := l.memberNeed(y); ok {
				return l.owed(at)
			}
			return 0
		}
	}
	return 0
}

// indirect follows a call through a pointer: of an import, or of a value.
func (l *lifter) indirect(x *inst) {
	st := l.st
	c, key := &callee{}, ""
	named := func(slot uint32) {
		name := l.p.imports[slot]
		if name != "" && name[0] != '?' {
			c.name, key = name, name
		} else if m, ok := parseMember(name); ok {
			c.name, c.member, key = name, m, name
		}
	}
	if m, ok := x.Args[0].(x86asm.Mem); ok && m.Base == 0 && m.Index == 0 {
		named(uint32(m.Disp)) //nolint:gosec // G115: an address
	}
	if r, ok := x.Args[0].(x86asm.Reg); ok { // the import's address, read once for several calls
		if n, _, _, known := register(r); known {
			v := st.regs[n].v
			if v != nil && v.kind == variable && v.a != nil {
				v = v.a
			}
			if v != nil && v.kind == load && v.a == nil && v.b == nil {
				named(uint32(v.num)) //nolint:gosec // G115: an address
			}
		}
	}
	if key == "" {
		to := l.read1(x, 0, 4)
		if slot, ok := l.slotOf(to); ok {
			l.callVirtual(x, slot)
			return
		}
		c.pointer = l.use(to)
	}
	if c.member != nil {
		l.callMember(x, key, c)
		return
	}
	n := l.cleanup(x)
	if n < 0 {
		// Arguments pushed early for a member that follows are not this call's.
		n = max(0, l.waiting()-l.owedMember(x.next))
		c.std = n > 0 && !runtimeLibrary(c.name) // several calls' arguments can be cleaned up at once
	}
	n = min(n, l.waiting())
	var args []*value
	if l.p.fastcall && c.pointer != nil {
		c.std, n = false, 0
		for _, r := range []int{ecx, edx} {
			if q := st.regs[r]; q.v == nil || q.v.kind == saved {
				break
			} else {
				args = append(args, l.use(q.v))
			}
		}
	}
	args = append(args, l.pushed(n)...)
	if c.std {
		st.esp += 4 * n
	}
	l.take(n, c.std)
	l.finish(x, key, c, args)
}

// callMember is a call of an imported class member: the object is in ecx, and the member pops the arguments its name lists.
func (l *lifter) callMember(x *inst, key string, c *callee) {
	object := l.st.regs[ecx].v
	n := len(c.member.params)
	if object == nil || object.kind == saved || n > l.waiting() {
		refuse("a member of an imported class without its object or arguments")
	}
	args := append([]*value{l.use(object)}, l.pushed(n)...)
	c.std = true
	l.st.esp += 4 * n
	l.take(n, true)
	l.finish(x, key, c, args)
}

// runtimeLibrary reports whether an import is one of the C library's, which leave their arguments to the caller. The system's
// begin with a capital, but for a few string functions.
func runtimeLibrary(name string) bool {
	return name != "" && (name[0] == '_' || name[0] >= 'a' && name[0] <= 'z') && !strings.HasPrefix(name, "lstr")
}

// finish makes the call's value. It stands where its result is used, unless something else happens before that.
// args0 is the type of the object that a method is called on, or an empty one.
func args0(args []*value) *node {
	if len(args) == 0 {
		return &node{}
	}
	return args[0].typ.find()
}

func (l *lifter) finish(x *inst, key string, c *callee, args []*value) {
	st := l.st
	if key != "" { // one called with other numbers of arguments is declared once for each
		key = fmt.Sprintf("%s/%d", key, len(args))
	}
	if have := l.callees[key]; have != nil && key != "" {
		c = have
	} else if have := args0(args).virtual[c.slot]; c.virtual && have != nil && len(have.args) == len(args) {
		c = have
	} else {
		c.ret, c.retSize = &node{}, 4
		for _, a := range args {
			c.args, c.sizes = append(c.args, &node{}), append(c.sizes, a.size)
		}
		if key != "" {
			l.callees[key] = c
		}
	}
	if c.address == l.entry && c.address != 0 {
		join(c.ret, l.retType)
	}
	for i, a := range args {
		if a.size == 4 {
			join(c.args[i], a.typ)
		} else {
			c.sizes[i] = min(c.sizes[i], a.size)
		}
	}
	if c.method && !c.virtual {
		t := c.args[0].find()
		if t.methods == nil {
			t.methods = map[uint32]*callee{}
		}
		t.methods[c.address] = c
	}
	if c.virtual {
		c.args[0].find().addVirtual(c.slot, c)
	}
	st.epoch++
	v := &value{kind: invoke, size: 4, typ: c.ret, id: x.at, epoch: st.epoch, args: args, to: c}
	if l.bytes[x.at] {
		v.size, c.retSize = 1, 1
	}
	st.regs[ecx], st.regs[edx], st.flags = cell{}, cell{}, nil
	switch {
	case l.vars[x.at]:
		w := l.named(v)
		n := *v
		n.id, n.at = 0, v.id
		l.emit(&stmt{kind: assignTo, to: w, v: &n})
		v = w
	case l.dead[x.at]:
		n := *v
		n.id, n.at = 0, v.id
		l.emit(&stmt{kind: perform, v: &n})
	default:
		l.pending[x.at] = v
	}
	st.regs[eax] = cell{v: v}
	if v.size < 4 {
		st.regs[eax] = cell{low: v}
	}
}
