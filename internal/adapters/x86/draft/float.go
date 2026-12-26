package draft

import "golang.org/x/arch/x86/x86asm"

// floatCopy is the library value that is a number read in one floating-point size and stored in another: the destination,
// the source, and the size of each.
const floatCopy = "=f"

// floats are the C types of the sizes the coprocessor reads and writes.
var floats = map[int64]string{4: "float", 8: "double", 10: "long double"}

// loaded is a number on the coprocessor's stack: where it came from and in which size.
type loaded struct {
	from *value
	size int
}

// addressOf is the address a memory operand names, as lea would compute it.
func (l *lifter) addressOf(x *inst) *value {
	m, ok := x.Args[0].(x86asm.Mem)
	if !ok || floatSize(x) == 0 {
		refuse("%s", x.Op)
	}
	keep := l.st.regs[eax]
	lea := *x
	lea.Op = x86asm.LEA
	lea.Args = x86asm.Args{x86asm.EAX, m}
	l.lea(&lea)
	c := l.st.regs[eax]
	l.st.regs[eax] = keep
	if c.v == nil {
		refuse("%s", x.Op)
	}
	return l.use(c.v)
}

// float follows the coprocessor's loads and stores. Only a number loaded and at once stored is read: that is an
// assignment from one floating-point type to another.
func (l *lifter) float(x *inst) {
	if x.Op == x86asm.FLD {
		if l.fp != nil {
			refuse("FLD")
		}
		l.fp = &loaded{from: l.addressOf(x), size: floatSize(x)}
		return
	}
	if l.fp == nil {
		refuse("%s", x.Op)
	}
	to := l.addressOf(x)
	l.emit(&stmt{kind: perform, v: &value{kind: library, size: 4, typ: &node{}, op: floatCopy,
		args: []*value{to, l.fp.from, number(int64(floatSize(x)), 4), number(int64(l.fp.size), 4)}}})
	l.fp = nil
	l.st.epoch++
}

// floatSize is the size in memory of the number x loads or stores, by its opcode: 0 when it is not one of the three.
func floatSize(x *inst) int {
	switch x.Opcode >> 24 {
	case 0xd9:
		return 4
	case 0xdd:
		return 8
	case 0xdb:
		return 10
	}
	return 0
}
