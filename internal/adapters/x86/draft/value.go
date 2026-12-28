package draft

import "sort"

// node is a type: what a 4-byte value points at. Two values that meet have one type, so nodes are joined, and a value
// whose node has members is a pointer to a structure.
type node struct {
	up      *node
	fields  map[int]*field
	methods map[uint32]*callee
	virtual map[int]*callee // by the place in the table that offset 0 points to
	size    int             // of a local structure
}

type field struct {
	size     int
	typ      *node
	unsigned bool // it was read with movzx, or compared as unsigned
	signed   bool // it was read with movsx, or compared as signed
}

// noSign reports whether a byte or a word is unsigned. Without a sign in the code it is: a signed one shows in movsx, and the
// compiler treats "x & 0xfff" of a short and of an unsigned short differently.
func (f *field) noSign() bool { return f.size < 4 && (f.unsigned || !f.signed) }

func (n *node) find() *node {
	for n.up != nil {
		n = n.up
	}
	return n
}

// hidden reports whether the member at off lies inside one before it: a structure cannot declare both.
func (n *node) hidden(off int) bool {
	offs := make([]int, 0, len(n.fields))
	for o := range n.fields {
		offs = append(offs, o)
	}
	sort.Ints(offs)
	at := 0
	for _, o := range offs {
		if o >= at {
			at = o + n.fields[o].size
		} else if o == off {
			return true
		}
	}
	return false
}

func (n *node) pointer() bool {
	n = n.find()
	return len(n.fields) > 0 || len(n.methods) > 0 || len(n.virtual) > 0
}

// join makes two types one.
func join(a, b *node) {
	a, b = a.find(), b.find()
	if a == b {
		return
	}
	b.up = a
	a.size = max(a.size, b.size)
	for k, m := range b.methods {
		if a.methods == nil {
			a.methods = map[uint32]*callee{}
		}
		a.methods[k] = m
	}
	for k, m := range b.virtual {
		if have := a.find().virtual[k]; have != nil {
			have.merge(m)
		} else {
			a.find().addVirtual(k, m)
		}
	}
	for off, f := range b.fields {
		a = a.find()
		if have := a.fields[off]; have == nil {
			if a.fields == nil {
				a.fields = map[int]*field{}
			}
			a.fields[off] = f
		} else if have.size == 4 && f.size == 4 {
			join(have.typ, f.typ)
		}
	}
}

func (n *node) addVirtual(slot int, c *callee) {
	if n.virtual == nil {
		n.virtual = map[int]*callee{}
	}
	n.virtual[slot] = c
}

type kind uint8

const (
	variable  kind = iota // name
	parameter             // num
	constant              // num
	global                // num: the address of a global
	function              // num: the address of a function
	frame                 // num: an address in the stack frame, from the return address on
	load                  // a: the base or nil for a global, b: the index or nil, num: the displacement or the address
	operation             // op, a, b
	unary                 // op, a
	extend                // a; signed
	truncate              // a
	compare               // op, a, b
	invoke                // to, args
	length                // a: strlen
	library               // op: the function, args
	scan                  // a: the end of a scan for a zero byte, half of a strlen
	truth                 // a: a word, num: the bit of it that is tested, op: how it was shifted down
	saved                 // a register's value on entry that is not an argument
	stepped               // a++ or a--: a, a variable, with op "+" or "-"
)

// value is what a register or a stack slot holds.
type value struct {
	kind   kind
	size   int
	typ    *node
	id     uint32 // the instruction that computed it; 0 when it has no identity
	at     uint32 // the instruction that computed it, also in a copy that has no identity
	epoch  int
	op     string
	num    int64
	scale  int
	a, b   *value
	args   []*value
	to     *callee
	signed bool
}

// callee is a function that the drafted one calls, as the draft declares it.
type callee struct {
	address uint32
	name    string // of an import; empty for a function of the program
	pointer *value // the value called, when it is neither
	method  bool
	member  *memberImport // of an imported class member, called with its object in ecx
	virtual bool          // a method called through the object's table, at slot
	slot    int
	std     bool // it pops its arguments
	args    []*node
	sizes   []int
	ret     *node
	retSize int
}

// merge makes two readings of one function's declaration one, when they agree on how many arguments it takes.
func (c *callee) merge(d *callee) {
	if c == d || len(c.args) != len(d.args) {
		return
	}
	for i := range c.args {
		if i > 0 { // the first is the object, whose types are being joined
			join(c.args[i], d.args[i])
			c.sizes[i] = min(c.sizes[i], d.sizes[i])
		}
	}
	join(c.ret, d.ret)
}

func (l *lifter) value(k kind, size int) *value { return &value{kind: k, size: size, typ: &node{}} }

func number(n int64, size int) *value {
	return &value{kind: constant, size: size, typ: &node{}, num: n & (1<<(8*size) - 1)}
}

func (v *value) is(n int64) bool {
	return v != nil && v.kind == constant && v.num == n&(1<<(8*v.size)-1)
}

func (v *value) signedNumber() int64 {
	n := v.num
	if n>>(8*v.size-1)&1 == 1 {
		n -= 1 << (8 * v.size)
	}
	return n
}

// highProduct is the operation that stands for the high half of a long multiplication by a constant, until quotient turns
// it into a division.
const highProduct = "mulhi"

func bin(op string, a, b *value) *value {
	return &value{kind: operation, size: a.size, typ: &node{}, op: op, a: a, b: b}
}

// cell is a register: its value, and the value of its low part when that was written since.
type cell struct {
	v, low *value
	taken  bool // on the stack: a call has had it as an argument, and only its clean-up is still to come
}

// state is what is known at one point of the function.
type state struct {
	regs  [registers]cell
	stack map[int]cell // pushed values, by offset from the return address
	esp   int
	flags *flagState
	epoch int
}

type flagState struct {
	kind string // cmp, test (against zero), neg
	a, b *value
}

func (s *state) clone() *state {
	n := *s
	n.stack = make(map[int]cell, len(s.stack))
	for k, v := range s.stack {
		n.stack[k] = v
	}
	return &n
}

// stmt is a statement of the draft before its types are known.
type stmt struct {
	kind   stmtKind
	to, v  *value
	target uint32
	when   []arm // of a switch
	body   []*stmt
	par    []pairing
}

type stmtKind uint8

const (
	assignTo stmtKind = iota // to = v
	perform                  // v
	giveBack                 // return v
	jumpTo                   // goto target
	mark                     // target:
	branch                   // if (v) body
	choose                   // switch (v) when; body is the default
	together                 // par, all at once
)

type arm struct {
	values []int64
	other  bool // the default
	body   []*stmt
}

type pairing struct{ to, v *value }

// structCopy is the library value that is a whole structure assigned: the destination, the source and the size.
const structCopy = "="
