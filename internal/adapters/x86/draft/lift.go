package draft

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Options choose between ways to draft one function.
type Options struct {
	Returns bool // it returns a value
	Repeat  bool // a value read from memory twice is written twice, not kept in a variable
	Rough   bool // what cannot be read becomes a variable that nothing sets, instead of ending the draft
}

// errRefused is a function the reader cannot draft; the text says why.
type errRefused struct{ why string }

func (e errRefused) Error() string { return e.why }

func refuse(format string, args ...any) { panic(errRefused{fmt.Sprintf(format, args...)}) }

// gap ends the draft, or gives a rough one a variable that nothing sets. Such a variable is often what the source had: one
// that is set on some of the ways only.
func (l *lifter) gap(name, format string, args ...any) *value {
	if !l.o.Rough {
		refuse(format, args...)
	}
	return l.variable("gap."+name, 4, &node{})
}

// ErrUnknown is returned for an address that is no function of the program, or whose code cannot be followed.
var ErrUnknown = errors.New("the function's code cannot be followed")

type lifter struct {
	stateSlot int // where an exception frame keeps its state; 1 when there is no frame
	p         *Program
	entry     uint32
	f         *flow
	o         Options

	nreg, nstack int
	method       bool

	// found out from round to round
	vars  map[uint32]bool // values that need a variable
	dead  map[uint32]bool // calls whose result nobody uses
	bytes map[uint32]bool // calls whose result is used as a byte
	locs  map[int]bool    // frame offsets whose address is taken
	room  bool            // the function begins with push ecx to make room for a local

	// of this round
	params   []*value
	read     map[int]map[int]bool // parameter -> sizes it is read in
	uses     map[uint32]int
	want     map[uint32]bool
	pending  map[uint32]*value // calls that nothing used yet
	low, all map[uint32]bool   // calls used as a byte, as a whole
	slots    map[int]*value
	locTypes map[int]*node
	names    map[string]*value
	order    []*value // variables in the order they appeared
	callees  map[string]*callee
	globals  map[uint32]*field
	arrays   map[uint32]bool
	frame    int
	reserved uint32 // the push ecx that last made room for a local
	retType  *node
	retSize  int
	newLoc   bool
	signs    map[int64]bool // variables that are signed
	words    bool           // a register's low half is stepped
	gives    bool           // some way out has a value in eax
	strings  bool
	fp       *loaded // the number on the coprocessor's stack
	half     *value  // the length of a rep movsd whose rep movsb follows
	halfDst  *value
	halfSrc  *value
	skip     uint32 // the instructions before this address were read with an earlier one

	live map[uint32]set
	home map[uint32]uint32 // the block of each instruction
	at   uint32            // the block that is being read
	st   *state
	out  []*stmt
}

// lift reads the function into statements.
func (p *Program) lift(entry uint32, o Options) (l *lifter, body []*stmt, err error) {
	f, sh := p.flows[entry], p.calls[entry]
	if f == nil || sh == nil {
		return nil, nil, ErrUnknown
	}
	l = &lifter{p: p, entry: entry, f: f, o: o, vars: map[uint32]bool{}, dead: map[uint32]bool{}, bytes: map[uint32]bool{}, locs: map[int]bool{}}
	pops := max(sh.pops, 0)
	if p.fastcall {
		if sh.ecx {
			l.nreg = 1
		}
		if sh.edx || pops > 0 {
			l.nreg = 2
		}
		l.nstack = pops / 4
	} else {
		l.nstack = sh.stack
		if pops > 0 {
			l.nstack = pops / 4
		}
		if sh.ecx && (pops > 0 || sh.stack == 0) {
			l.method, l.nreg = true, 1
		}
	}
	l.liveness()
	l.home = map[uint32]uint32{}
	for b, code := range f.blocks {
		for _, x := range code {
			l.home[x.at] = b
		}
	}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(errRefused)
			if !ok {
				panic(r)
			}
			l, body, err = nil, nil, e
		}
	}()
	for round := 0; ; round++ {
		if round == 14 {
			refuse("the variables did not settle")
		}
		l.start()
		b, again := l.round()
		if !again && l.settled() {
			if o.Returns && !l.gives {
				refuse("no value to return")
			}
			return l, b, nil
		}
	}
}

// errAgain ends a round early, because it found out something that changes how the function is read from its start.
type errAgain struct{}

func (l *lifter) round() (body []*stmt, again bool) {
	defer func() {
		if r := recover(); r != nil {
			if _, ok := r.(errAgain); !ok {
				panic(r)
			}
			again = true
		}
	}()
	return l.blocks(), false
}

func (l *lifter) start() {
	l.params, l.read = nil, map[int]map[int]bool{}
	for i := 0; i < l.nreg+l.nstack; i++ {
		v := l.value(parameter, 4)
		v.num = int64(i)
		l.params = append(l.params, v)
	}
	l.uses, l.want, l.pending = map[uint32]int{}, map[uint32]bool{}, map[uint32]*value{}
	l.low, l.all = map[uint32]bool{}, map[uint32]bool{}
	l.slots, l.locTypes = map[int]*value{}, map[int]*node{}
	l.names, l.order, l.callees = map[string]*value{}, nil, map[string]*callee{}
	l.globals, l.arrays = map[uint32]*field{}, map[uint32]bool{}
	l.frame, l.retType, l.retSize, l.newLoc, l.strings, l.half, l.skip, l.gives, l.words = 0, &node{}, 0, false, false, nil, 0, false, false
	l.reserved = 0
	l.fp = nil
	l.st, l.out = &state{stack: map[int]cell{}}, nil
	l.stateSlot = 1
	l.signs = map[int64]bool{}
	for i := 0; i < l.nreg; i++ {
		l.st.regs[ecx+i].v = l.params[i]
	}
}

// settled takes what the round found out into the next one, and reports whether there was nothing new.
func (l *lifter) settled() bool {
	done := !l.newLoc
	for id := range l.want {
		if !l.vars[id] {
			l.vars[id], done = true, false
		}
	}
	for id, n := range l.uses {
		if n > 1 && !l.vars[id] && (l.pending[id] != nil || !l.o.Repeat) {
			l.vars[id], done = true, false
		}
	}
	for id := range l.pending {
		if l.uses[id] == 0 && !l.vars[id] && !l.dead[id] {
			l.dead[id], done = true, false
		}
	}
	for id := range l.dead {
		if l.vars[id] {
			delete(l.dead, id)
		}
	}
	for id := range l.low {
		if !l.all[id] && !l.bytes[id] {
			l.bytes[id], done = true, false
		}
	}
	return done
}

func (l *lifter) liveness() {
	use, def := map[uint32]set{}, map[uint32]set{}
	for b, code := range l.f.blocks {
		var u, d set
		for _, x := range code {
			r, w := touches(x)
			if (x.Op == x86asm.CALL || l.p.leaves(x, l.entry)) && x.rel {
				r, w = 0, scratch
				if s := l.p.calls[x.to]; s != nil {
					if s.ecx {
						r |= 1 << ecx
					}
					if s.edx {
						r |= 1 << edx
					}
				}
			}
			if x.Op == x86asm.RET && l.o.Returns {
				r |= 1 << eax
			}
			u |= r &^ d
			d |= w
		}
		use[b], def[b] = u, d
	}
	l.live = use
	for changed := true; changed; {
		changed = false
		for b := range l.f.blocks {
			n := l.live[b]
			for _, t := range l.f.next[b] {
				n |= l.live[t] &^ def[b]
			}
			if n != l.live[b] {
				l.live[b], changed = n, true
			}
		}
	}
}

// ---- values

// use is what a value looks like where the text reads it. A call or a load that cannot stay where it was computed asks for
// a variable, which the next round gives it.
func (l *lifter) use(v *value) *value {
	switch v.kind {
	case variable, parameter, constant, global, function, frame:
		return v
	case saved:
		return l.gap(fmt.Sprintf("r%d", v.num), "a saved register is used")
	case scan:
		refuse("a scan that is no strlen")
	}
	if v.id != 0 {
		if l.vars[v.id] {
			return l.named(v)
		}
		l.uses[v.id]++
		if v.kind == invoke && v.epoch != l.st.epoch || v.kind == load && v.epoch < l.st.epoch || v.kind == length && v.epoch < l.st.epoch {
			l.want[v.id] = true
		}
		if v.kind == invoke && !l.straight(l.home[v.id], l.at) {
			l.want[v.id] = true // it would move under a condition, or out of a loop
		}
	}
	n := *v
	if v.id != 0 {
		n.id, n.at = 0, v.id
	}
	if v.a != nil {
		n.a = l.use(v.a)
	}
	if v.b != nil {
		n.b = l.use(v.b)
	}
	if v.kind == invoke {
		return &n // its arguments were taken when it was made
	}
	return &n
}

// named is the variable that holds a computed value.
func (l *lifter) named(v *value) *value {
	w := l.variable(fmt.Sprintf("i%x.%d", v.id, v.size), v.size, v.typ)
	w.signed = v.signed
	if v.kind == load {
		w.a = v // so that a later instruction can tell what the variable holds
	}
	return w
}

// straight reports whether the block from always leads to the block to, without a choice on the way.
func (l *lifter) straight(from, to uint32) bool {
	for range l.f.blocks {
		if from == to {
			return true
		}
		if len(l.f.next[from]) != 1 {
			return false
		}
		from = l.f.next[from][0]
	}
	return false
}

func (l *lifter) variable(key string, size int, t *node) *value {
	if w := l.names[key]; w != nil {
		return w
	}
	w := &value{kind: variable, size: size, typ: t, num: int64(len(l.order))}
	l.names[key] = w
	l.order = append(l.order, w)
	return w
}

func (l *lifter) emit(s *stmt) { l.out = append(l.out, s) }

// define gives a value the identity of the instruction that computed it.
func (l *lifter) define(v *value, x *inst) *value {
	switch v.kind {
	case constant, global, function, parameter, variable, frame, saved:
		return v
	}
	if v.id == 0 {
		v.id = x.at
	}
	if v.id == x.at && l.vars[v.id] {
		n := *v
		n.id, n.at = 0, v.id
		l.emit(&stmt{kind: assignTo, to: l.named(v), v: l.use(&n)})
		return l.named(v)
	}
	return v
}

func (l *lifter) get(r, size int, high bool) *value {
	c := l.st.regs[r]
	if c.v == nil && c.low == nil {
		c.v = l.gap(fmt.Sprintf("r%d", r), "a register without a value is read")
	}
	if high {
		v := c.low
		if v == nil || v.size < 2 {
			v = c.v
		}
		if v == nil {
			v = l.gap(fmt.Sprintf("r%d", r), "a register without a value is read")
		}
		return truncated(bin(">>", v, number(8, 4)), 1)
	}
	if size == 4 {
		if c.low != nil {
			if c.v.is(0) {
				return &value{kind: extend, size: 4, typ: &node{}, a: c.low}
			}
			return &value{kind: extend, size: 4, typ: &node{}, a: c.low, signed: true, op: anySign}
		}
		if c.v.kind == invoke || c.v.kind == variable {
			l.all[c.v.id] = true
		}
		return c.v
	}
	if c.low != nil {
		if c.low.size == size {
			return c.low
		}
		if c.low.size > size || c.v == nil {
			return l.cut(c.low, size)
		}
	}
	return l.cut(c.v, size)
}

// anySign marks a value made wider where the code does not say how: nothing looks at the upper part.
const anySign = "?"

// compared notes the sign that a comparison gives its operands.
func (l *lifter) compared(f *flagState, op string) {
	if op == "==" || op == "!=" {
		return
	}
	for _, v := range []*value{f.a, f.b} {
		if v.size < 4 && (v.kind == load || v.kind == variable) {
			l.signOf(v, strings.HasSuffix(op, "u"))
		}
	}
}

func truncated(v *value, size int) *value {
	return &value{kind: truncate, size: size, typ: &node{}, a: v}
}

func (l *lifter) cut(v *value, size int) *value {
	switch {
	case v.size == size:
		return v
	case v.kind == constant:
		return number(v.num, size)
	case v.kind == extend && v.a.size == size && v.id == 0:
		return v.a // with an identity it is one read of memory for all uses, which the part alone would lose
	case v.kind == parameter:
		if l.read[int(v.num)] == nil {
			l.read[int(v.num)] = map[int]bool{}
		}
		l.read[int(v.num)][size] = true
	case v.kind == invoke && size == 1:
		l.low[v.id] = true
	}
	return truncated(v, size)
}

func (l *lifter) put(r int, v *value, high bool) {
	c := &l.st.regs[r]
	switch {
	case high:
		old := c.v
		if c.low != nil {
			old = &value{kind: extend, size: 4, typ: &node{}, a: c.low, signed: true, op: anySign}
		}
		if old == nil || old.kind == saved {
			old = l.gap(fmt.Sprintf("r%d", r), "a high byte is written into nothing")
		}
		*c = cell{v: bin("|", bin("&", old, number(0xffff00ff, 4)), bin("<<", &value{kind: extend, size: 4, typ: &node{}, a: v}, number(8, 4)))}
	case v.size == 4:
		*c = cell{v: v}
	case v.size == 1 && c.low != nil && c.low.size == 2 && c.low.is(0): // xor cx,cx; mov cl,al: a byte made an unsigned short
		c.low = &value{kind: extend, size: 2, typ: &node{}, a: v}
	default:
		c.low = v
	}
}

// ---- memory

// exceptionChain reports whether m is fs:[0], the head of the thread's chain of exception frames.
func exceptionChain(m x86asm.Mem) bool {
	return m.Segment == x86asm.FS && m.Base == 0 && m.Index == 0 && m.Disp == 0
}

// place is where a memory operand lies.
type place struct {
	stack bool // off is an offset in the frame
	off   int64
	base  *value // nil for a global; off is then its address
	index *value
	scale int
}

func (l *lifter) place(m x86asm.Mem) place {
	if m.Segment != 0 && m.Segment != x86asm.DS && m.Segment != x86asm.ES && m.Segment != x86asm.SS {
		refuse("segment %s", m.Segment)
	}
	disp := uint32(m.Disp) //nolint:gosec // G115: a 32-bit displacement
	var base, index *value
	scale := int(m.Scale)
	if m.Base == x86asm.ESP {
		base = l.value(frame, 4)
		base.num = int64(l.st.esp)
	} else if m.Base != 0 {
		n, _, _, _ := register(m.Base)
		base = l.get(n, 4, false)
	}
	if m.Index != 0 {
		n, _, _, _ := register(m.Index)
		index = l.get(n, 4, false)
	}
	if base != nil && index != nil && index.kind == frame && base.kind != frame && scale == 1 {
		base, index = index, base
	}
	if base != nil && base.kind == frame {
		if index != nil {
			l.takeAddress(int(base.num) + int(int32(disp))) //nolint:gosec // G115: signed
			at := l.value(frame, 4)
			at.num = base.num + int64(int32(disp)) //nolint:gosec // G115: signed
			at.typ = l.locType(int(at.num))
			return place{base: at, index: index, scale: scale}
		}
		return place{stack: true, off: base.num + int64(int32(disp))} //nolint:gosec // G115: signed
	}
	if l.p.img.Contains(disp) {
		switch {
		case base == nil && index == nil:
			return place{off: int64(disp)}
		case index == nil:
			return place{off: int64(disp), index: base, scale: 1}
		case base == nil:
			return place{off: int64(disp), index: index, scale: scale}
		}
		g := l.address(disp)
		return place{base: bin("+", bin("+", base, scaled(index, scale)), g), scale: 1}
	}
	off := int64(int32(disp)) //nolint:gosec // G115: signed
	if base != nil && base.kind == global {
		return place{off: base.num + off, index: index, scale: scale}
	}
	if base == nil {
		if index == nil {
			refuse("an absolute address outside the program")
		}
		return place{base: scaled(index, scale), off: off, scale: 1}
	}
	return place{base: base, off: off, index: index, scale: scale}
}

func scaled(v *value, by int) *value {
	if by <= 1 {
		return v
	}
	return bin("*", v, number(int64(by), 4))
}

// address is the address of a global or of a function.
func (l *lifter) address(a uint32) *value {
	v := l.value(global, 4)
	v.num = int64(a)
	if l.p.code(a) {
		v.kind = function
	} else if l.globals[a] == nil {
		l.globals[a] = &field{typ: &node{}}
	}
	return v
}

func (l *lifter) takeAddress(off int) {
	if off >= 4 {
		return
	}
	if off == -4 && l.frame == 0 && !l.room {
		l.room = true
		panic(errAgain{})
	}
	if off >= 0 || off < -l.frame {
		refuse("an address outside the frame")
	}
	if !l.locs[off] {
		l.locs[off], l.newLoc = true, true
	}
}

// loc is the local structure that a frame offset lies in.
func (l *lifter) loc(off int) (int, bool) {
	best, ok := 0, false
	for o := range l.locs {
		if o <= off && (!ok || o > best) {
			best, ok = o, true
		}
	}
	return best, ok && off < 0 && off >= -l.frame
}

func (l *lifter) locType(off int) *node {
	if l.locTypes[off] == nil {
		l.locTypes[off] = &node{}
	}
	return l.locTypes[off]
}

func (l *lifter) argument(off int64) *value {
	i := l.nreg + int(off-4)/4
	if off >= 4 && off%4 == 0 && i < len(l.params) {
		return l.params[i]
	}
	return nil
}

// cellAt is the memory a place names, as a value that can be read or assigned.
func (l *lifter) cellAt(q place, size int) *value {
	v := &value{kind: load, size: size, typ: &node{}, num: q.off, epoch: l.st.epoch}
	if q.stack {
		o, ok := l.loc(int(q.off))
		if !ok {
			refuse("a stack slot without a value")
		}
		base := l.value(frame, 4)
		base.num, base.typ = int64(o), l.locType(o)
		q = place{base: base, off: q.off - int64(o)}
		v.num = q.off
	}
	if q.base == nil {
		a := uint32(q.off) //nolint:gosec // G115: an address
		g := l.globals[a]
		if g == nil {
			g = &field{typ: &node{}}
			l.globals[a] = g
		}
		if q.index != nil && q.scale == size && (g.size == 0 || g.size == size) {
			l.arrays[a] = true
		}
		if g.size == 0 && (q.index == nil || q.scale == size) {
			g.size = size
		}
		if q.index != nil && (!l.arrays[a] || q.scale != size) || g.size != size {
			base := l.address(a)
			if q.index != nil {
				base = bin("+", base, scaled(q.index, q.scale))
			}
			v.a, v.num, v.op = base, 0, "raw"
			return v
		}
		v.b, v.scale = q.index, size
		if size == 4 && q.index == nil {
			v.typ = g.typ
		}
		return v
	}
	v.a = q.base
	if q.index != nil {
		if q.scale == size && q.off%int64(size) == 0 {
			v.b, v.scale = q.index, size
			return v
		}
		v.a, v.op = bin("+", q.base, scaled(q.index, q.scale)), "raw"
		return v
	}
	n := q.base.typ.find()
	f := n.fields[int(q.off)]
	if f == nil && q.off >= 0 && !overlaps(n, int(q.off), size) {
		f = &field{size: size, typ: &node{}}
		if n.fields == nil {
			n.fields = map[int]*field{}
		}
		n.fields[int(q.off)] = f
	}
	if f == nil || f.size != size {
		v.op = "raw"
		return v
	}
	if size == 4 {
		v.typ = f.typ
	}
	return v
}

func overlaps(n *node, off, size int) bool {
	for o, f := range n.fields {
		if o < off+size && off < o+f.size {
			return true
		}
	}
	return false
}

func (l *lifter) slot(off, size int) *value {
	if w := l.slots[off]; w != nil {
		return w
	}
	w := l.variable(fmt.Sprintf("f%d", off), size, &node{})
	l.slots[off] = w
	return w
}

func resized(v *value, size int) *value {
	switch {
	case v.size == size:
		return v
	case v.size > size:
		if v.kind == constant {
			return number(v.num, size)
		}
		return truncated(v, size)
	case v.kind == constant:
		return number(v.signedNumber(), size)
	}
	return &value{kind: extend, size: size, typ: &node{}, a: v, signed: true, op: anySign}
}

func (l *lifter) load(m x86asm.Mem, size int) *value {
	if exceptionChain(m) {
		return number(0, size) // the compiler writes the exception frame itself: the source has no line for it
	}
	q := l.place(m)
	if q.stack {
		off := int(q.off)
		if _, ok := l.loc(off); !ok {
			if off < 0 && off >= -l.frame {
				return resized(l.slot(off, size), size)
			}
			if c, ok := l.st.stack[off]; ok && off < 4 {
				if c.low != nil {
					return resized(c.low, size)
				}
				return l.cut(c.v, size)
			}
			if p := l.argument(q.off); p != nil {
				return l.cut(p, size)
			}
			return resized(l.gap(fmt.Sprintf("s%d", off), "a stack slot without a value"), size)
		}
	}
	return l.cellAt(q, size)
}

func (l *lifter) store(m x86asm.Mem, v *value, size int) {
	if exceptionChain(m) {
		return // the compiler writes the exception frame itself: the source has no line for it
	}
	q := l.place(m)
	if q.stack {
		off := int(q.off)
		if p := l.argument(q.off); p != nil {
			// The parameter gets a new value: a register that holds the old one needs it in a variable first.
			for r := range l.st.regs {
				if c := &l.st.regs[r]; c.v == p && v != p {
					w := l.variable(fmt.Sprintf("o%d.%d.%d", off, r, len(l.order)), 4, p.typ)
					l.emit(&stmt{kind: assignTo, to: w, v: p})
					c.v = w
				}
			}
			v = l.use(v)
			if v.size < 4 {
				v = resized(v, 4)
			} else {
				join(p.typ, v.typ)
			}
			l.emit(&stmt{kind: assignTo, to: p, v: v})
			return
		}
		if _, ok := l.loc(off); !ok {
			if off < 0 && off >= -l.frame {
				w := l.slot(off, size)
				v = resized(l.use(v), w.size)
				if v.size == 4 {
					join(w.typ, v.typ)
				}
				l.emit(&stmt{kind: assignTo, to: w, v: v})
				return
			}
			if off < 0 {
				l.st.stack[off] = cell{v: resized(v, 4)}
				return
			}
			w := l.gap(fmt.Sprintf("s%d", off), "a write outside the frame")
			l.emit(&stmt{kind: assignTo, to: w, v: resized(l.use(v), 4)})
			return
		}
	}
	to, kept := l.cellAt(q, size), v
	v = l.use(v)
	at := l.use(to)
	if size == 4 {
		join(to.typ, v.typ)
	}
	l.emit(&stmt{kind: assignTo, to: at, v: v})
	l.stale(to)
	if f := l.st.flags; f != nil && kept.id != 0 && f.a != nil && f.a.id == kept.id && f.a.size == size {
		f.a = l.cellAt(q, size) // and cl,al; mov [x],cl; je: the source tests x, or the assignment
	}
}

// stale makes every pending read of the memory just written a variable.
func (l *lifter) stale(to *value) {
	var walk func(v *value)
	walk = func(v *value) {
		if v == nil {
			return
		}
		if v.kind == load && v.id != 0 && v.num == to.num && (v.a == nil) == (to.a == nil) {
			v.epoch = -1
		}
		walk(v.a)
		walk(v.b)
	}
	for r := range l.st.regs {
		walk(l.st.regs[r].v)
		walk(l.st.regs[r].low)
	}
	for _, c := range l.st.stack {
		walk(c.v)
	}
}

func (l *lifter) read1(x *inst, i int, size int) *value {
	switch a := x.Args[i].(type) {
	case x86asm.Reg:
		n, size, high, ok := register(a)
		if !ok {
			refuse("register %s", a)
		}
		if n == esp {
			v := l.value(frame, 4)
			v.num = int64(l.st.esp)
			return v
		}
		return l.get(n, size, high)
	case x86asm.Imm:
		if size == 4 && l.p.img.Contains(uint32(a)) { //nolint:gosec // G115: a 32-bit immediate
			return l.address(uint32(a)) //nolint:gosec // G115: as above
		}
		return number(int64(a), size)
	case x86asm.Mem:
		v := l.load(a, size)
		return v
	}
	refuse("operand %v of %s", x.Args[i], x.Op)
	return nil
}

func (l *lifter) write(x *inst, v *value) {
	switch a := x.Args[0].(type) {
	case x86asm.Reg:
		n, _, high, ok := register(a)
		if !ok {
			refuse("register %s", a)
		}
		l.put(n, l.define(v, x), high)
	case x86asm.Mem:
		l.store(a, v, v.size)
	default:
		refuse("%s into %v", x.Op, a)
	}
}

func sizeOf(x *inst, i int) int {
	switch a := x.Args[i].(type) {
	case x86asm.Reg:
		_, size, _, _ := register(a)
		return size
	case x86asm.Mem:
		return x.MemBytes
	}
	return x.DataSize / 8
}

// ---- control

// blocks drafts every block under a label, in the order of their addresses. Where paths meet, a register that differs
// between them becomes a variable.
func (l *lifter) blocks() []*stmt {
	f := l.f
	pred := map[uint32][]uint32{}
	for b, ts := range f.next {
		for _, t := range ts {
			if f.blocks[t] == nil {
				refuse("a jump out of the function")
			}
			pred[t] = append(pred[t], b)
		}
	}
	for t := range pred {
		sort.Slice(pred[t], func(i, j int) bool { return pred[t][i] < pred[t][j] })
	}
	var rpo []uint32
	seen := map[uint32]bool{}
	var visit func(b uint32)
	visit = func(b uint32) {
		seen[b] = true
		for _, t := range f.next[b] {
			if !seen[t] {
				visit(t)
			}
		}
		rpo = append(rpo, b)
	}
	visit(l.entry)
	for i, j := 0, len(rpo)-1; i < j; i, j = i+1, j-1 {
		rpo[i], rpo[j] = rpo[j], rpo[i]
	}
	pos := map[uint32]int{}
	for i, b := range rpo {
		pos[b] = i
	}
	type edge struct {
		st   *state
		out  *stmt // the assignments made on this way in
		from uint32
	}
	in := map[uint32][]edge{}
	enter := &stmt{kind: together}
	if len(pred[l.entry]) > 0 {
		in[l.entry] = []edge{{l.st, enter, l.entry}}
	}
	type at struct {
		block uint32
		reg   int
	}
	phi := map[at]*value{}
	start := map[uint32]*state{l.entry: l.st}
	body := map[uint32][]*stmt{}
	for _, b := range rpo {
		if b != l.entry || len(pred[b]) > 0 {
			ways := in[b]
			if len(ways) == 0 {
				refuse("a block that nothing reaches first")
			}
			n := ways[0].st.clone()
			late := false
			var changed set
			for _, q := range pred[b] {
				late = late || pos[q] >= pos[b]
			}
			if late || len(ways) > 1 {
				n.flags = nil
			}
			framed := n.regs[ebp].v != nil && n.regs[ebp].v.kind == frame
			if framed {
				level(n, ways[0].st.esp, func(i int) *state { return ways[i].st }, len(ways))
			}
			for _, w := range ways {
				if w.st.esp != n.esp && !l.o.Rough && (!framed || !deferred(w.st, n.esp)) {
					refuse("the stack depth differs where paths meet")
				}
				n.epoch = max(n.epoch, w.st.epoch)
			}
			if late || len(ways) > 1 {
				n.epoch++
			}
			if late {
				loop, work := map[uint32]bool{b: true}, []uint32{}
				for _, q := range pred[b] {
					if pos[q] >= pos[b] {
						work = append(work, q)
					}
				}
				for len(work) > 0 {
					q := work[len(work)-1]
					if work = work[:len(work)-1]; !loop[q] {
						loop[q] = true
						work = append(work, pred[q]...)
					}
				}
				for q := range loop {
					for _, x := range f.blocks[q] {
						_, w := touches(x)
						changed |= w
					}
				}
			}
			for r := 0; r < registers; r++ {
				if r == esp {
					continue
				}
				same := true
				for _, w := range ways {
					same = same && w.st.regs[r] == ways[0].st.regs[r]
				}
				if same && !changed.has(r) {
					continue
				}
				if !l.live[b].has(r) {
					if first := ways[0].st.regs[r].v; !same || first == nil || first.kind != saved {
						n.regs[r] = cell{}
					}
					continue
				}
				size, bad := 4, false
				for _, w := range ways {
					c := w.st.regs[r]
					if c.v == nil && c.low == nil || c.v != nil && c.v.kind == saved && c.low == nil {
						bad = true
					} else if c.low != nil {
						size = min(size, c.low.size)
					}
				}
				if bad {
					n.regs[r] = cell{}
					continue
				}
				v := l.variable(fmt.Sprintf("m%x.%d", b, r), size, &node{})
				size = v.size
				phi[at{b, r}] = v
				n.regs[r] = cell{v: v}
				if size < 4 {
					n.regs[r] = cell{low: v}
				}
				for _, w := range ways {
					l.at = w.from
					l.along(w.st, w.out, v, w.st.regs[r])
				}
			}
			var slots []int
			for k := range n.stack {
				slots = append(slots, k)
			}
			sort.Ints(slots)
			for _, k := range slots {
				same, known := true, k >= n.esp
				for _, w := range ways {
					c, ok := w.st.stack[k]
					same = same && c == n.stack[k]
					known = known && ok && (c.low != nil || c.v != nil && c.v.kind != saved)
				}
				if same {
					continue
				}
				if !known || late {
					delete(n.stack, k)
					continue
				}
				// Each way in pushed an argument of its own.
				v := l.variable(fmt.Sprintf("m%x.s%d", b, k), 4, &node{})
				for _, w := range ways {
					l.at = w.from
					l.along(w.st, w.out, v, w.st.stack[k])
				}
				n.stack[k] = cell{v: v}
			}
			start[b] = n
		}
		l.st, l.out, l.at = start[b].clone(), nil, b
		code := f.blocks[b]
		last := code[len(code)-1]
		lowered := f.chains[last.at]
		upto := len(code) - 1
		if lowered != nil {
			upto = lowered.start
		}
		for _, x := range code[:upto] {
			l.step(x)
		}
		if l.fp != nil {
			refuse("FLD") // loaded and never stored in this block
		}
		going := func(t uint32) []*stmt {
			s := l.st.clone()
			moves := &stmt{kind: together}
			if pos[t] <= pos[b] {
				for r := 0; r < registers; r++ {
					if v := phi[at{t, r}]; v != nil {
						c := s.regs[r]
						if c.v == nil && c.low == nil || c.v != nil && c.v.kind == saved && c.low == nil {
							continue // what a call left in it is not read before it is written
						}
						l.along(s, moves, v, c)
					}
				}
				if s.esp != start[t].esp && !l.o.Rough {
					refuse("the stack depth differs round a loop")
				}
			} else {
				in[t] = append(in[t], edge{s, moves, b})
			}
			return []*stmt{moves, {kind: jumpTo, target: t}}
		}
		switch {
		case last.Op == x86asm.RET:
			l.giveBack()
		case l.p.leaves(last, l.entry):
			l.direct(last, last.to, true)
			l.giveBack()
		case last.Op == x86asm.JMP && last.rel:
			l.out = append(l.out, going(last.to)...)
		case last.Op == x86asm.JMP:
			l.choose(last, going)
		case lowered != nil:
			v := l.get(lowered.reg, 4, false)
			// The chain has taken from the register, so what it holds in the cases is not the value.
			l.st.regs[lowered.reg], l.st.flags = cell{}, nil
			s := &stmt{kind: choose, v: l.use(v)}
			for _, a := range lowered.arms {
				s.when = append(s.when, arm{values: a.values, other: a.other, body: going(a.to)})
			}
			l.emit(s)
		case last.Op == x86asm.JO:
			refuse("a jump on overflow")
		case jumps(last.Op):
			c := l.condition(conditions[last.Op])
			// The way out is taken first, so that its state is the one before the branch.
			away := going(last.to)
			l.emit(&stmt{kind: branch, v: c, body: away})
			l.out = append(l.out, going(last.next)...)
		default:
			l.step(last)
			l.out = append(l.out, going(last.next)...)
		}
		body[b] = l.out
	}
	order := append([]uint32(nil), rpo...)
	sort.Slice(order, func(i, j int) bool {
		if (order[i] == l.entry) != (order[j] == l.entry) {
			return order[i] == l.entry
		}
		return order[i] < order[j]
	})
	stepHome(body, rpo)
	for _, b := range rpo {
		body[b] = stepInside(body[b], func(v *value) bool {
			for q, l := range body {
				for _, s := range l {
					if q != b && mentioned(s, v) {
						return true
					}
				}
			}
			return false
		})
	}
	out := []*stmt{enter}
	for i, b := range order {
		out = append(out, &stmt{kind: mark, target: b})
		s := body[b]
		if n := len(s); n > 0 && i+1 < len(order) && s[n-1].kind == jumpTo && s[n-1].target == order[i+1] {
			s = s[:n-1]
		}
		out = append(out, s...)
	}
	return out
}

// along assigns a register's value to the variable that stands for it where paths meet.
func (l *lifter) along(s *state, moves *stmt, to *value, c cell) {
	v := c.v
	if c.low != nil && (to.size < 4 || c.v == nil) {
		v = c.low
	} else if c.low != nil {
		v = &value{kind: extend, size: 4, typ: &node{}, a: c.low, signed: true, op: anySign}
	}
	if v == to {
		return
	}
	was := l.st
	l.st = s
	v = resized(l.use(v), to.size)
	l.st = was
	if to.size == 4 {
		join(to.typ, v.typ)
	}
	moves.par = append(moves.par, pairing{to, v})
}

func (l *lifter) giveBack() {
	if !l.o.Returns {
		l.emit(&stmt{kind: giveBack})
		return
	}
	c := l.st.regs[eax]
	l.gives = l.gives || c.low != nil || c.v != nil && c.v.kind != saved
	switch {
	case c.low != nil && !c.v.is(0):
		l.retSize = c.low.size
		l.emit(&stmt{kind: giveBack, v: l.use(c.low)})
	case c.v == nil && c.low == nil, c.low == nil && c.v.kind == saved:
		// On this way eax holds nothing of this function's: the source left the value out, or had a variable that was never set.
		l.emit(&stmt{kind: giveBack, v: l.variable("gap.return", 4, &node{})})
		return
	default:
		v := l.use(l.get(eax, 4, false))
		join(l.retType, v.typ)
		l.emit(&stmt{kind: giveBack, v: v})
	}
}

// condition is the comparison that a conditional jump or a set makes of the flags.
func (l *lifter) condition(op string) *value {
	f := l.st.flags
	if f == nil || f.kind == "neg" {
		f = &flagState{kind: "test", a: l.gap("flags", "flags of an instruction that is not followed"), b: number(0, 4)}
	}
	l.compared(f, op)
	a, b := l.use(f.a), l.use(f.b)
	switch op {
	case "<0":
		op = "<"
	case ">=0":
		op = ">="
	}
	if (op == "==" || op == "!=") && a.size == 4 && b.size == 4 && a.kind != constant && b.kind != constant && a.kind != global && b.kind != global {
		join(a.typ, b.typ)
	}
	return &value{kind: compare, size: 4, typ: &node{}, op: op, a: a, b: b}
}

// choose drafts the jump of a switch.
func (l *lifter) choose(x *inst, going func(uint32) []*stmt) {
	to := l.f.tables[x.at]
	m, ok := x.Args[0].(x86asm.Mem)
	if to == nil || !ok {
		refuse("a jump to a computed address")
	}
	n, _, _, _ := register(m.Index)
	v := l.get(n, 4, false)
	for v.kind == extend && v.a.kind == load && v.a.a == nil && v.a.b != nil || v.kind == load && v.size == 1 {
		// through the table of bytes: its index is the value
		if v.kind == extend {
			v = v.a
		}
		v = v.b
	}
	bias := int64(0)
	if v.kind == operation && (v.op == "+" || v.op == "-") && v.b.kind == constant && v.id != 0 && !l.vars[v.id] {
		if bias = v.b.signedNumber(); v.op == "+" {
			bias = -bias
		}
		v = v.a
	}
	s := &stmt{kind: choose, v: l.use(v)}
	other, rest := l.f.others[x.at]
	number := l.f.number[x.at]
	at := map[uint32]int{}
	first := []int{} // the entry of the table that each arm has
	for i, t := range to {
		k, ok := at[t]
		if !ok {
			k = len(s.when)
			at[t] = k
			s.when = append(s.when, arm{other: rest && t == other, body: going(t)})
			first = append(first, k)
			if number != nil {
				first[k] = number[i]
			}
		}
		if !s.when[k].other { // a value that goes where all the others go needs no case
			s.when[k].values = append(s.when[k].values, int64(i)+bias)
		}
	}
	// The compiler gives the entries of the table to the cases in the order in which the source has them.
	order := make([]int, len(first))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(i, j int) bool { return first[order[i]] < first[order[j]] })
	arms := make([]arm, 0, len(s.when)+1)
	for _, i := range order {
		arms = append(arms, s.when[i])
	}
	if _, ok := at[other]; rest && !ok {
		arms = append(arms, arm{other: true, body: going(other)})
	}
	s.when = arms
	l.emit(s)
}

// level takes the joined state up to the shallowest depth of the ways into it. A function with a frame pointer may leave
// a call's arguments on the stack on one way, because leaving the frame drops them with everything else.
func level(n *state, depth int, way func(int) *state, ways int) {
	for i := range ways {
		depth = max(depth, way(i).esp)
	}
	for ; n.esp < depth; n.esp += 4 {
		delete(n.stack, n.esp)
	}
}

// deferred reports whether all that s has below depth are arguments a call has had, only waiting to be taken off.
func deferred(s *state, depth int) bool {
	for at := s.esp; at < depth; at += 4 {
		if c, ok := s.stack[at]; !ok || !c.taken {
			return false
		}
	}
	return s.esp <= depth
}
