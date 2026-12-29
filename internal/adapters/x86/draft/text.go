package draft

import (
	"fmt"
	"math/bits"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/csrc"
)

// writer turns the statements into a source, once every type is known.
type writer struct {
	*lifter
	ids    map[*node]int
	queue  []*node
	temps  int
	extra  []*csrc.Stmt // declarations of the temporaries
	whole  map[int]bool // parameters whose whole value the text reads or writes
	bits   map[string]*csrc.Item
	copies map[int]bool // the sizes of the structures assigned whole
}

func (w *writer) tag(n *node) string {
	n = n.find()
	if w.ids[n] == 0 {
		w.ids[n] = len(w.ids) + 1
		w.queue = append(w.queue, n)
	}
	return "S" + strconv.Itoa(w.ids[n])
}

func (w *writer) typeName(n *node, size int, unsigned bool) string {
	if size == 8 {
		return "__int64"
	}
	t := map[int]string{1: "char", 2: "short"}[size]
	switch {
	case t != "" && unsigned:
		return "unsigned " + t
	case t != "":
		return t
	case n.pointer():
		return w.tag(n) + " *"
	}
	return "int"
}

func plainType(size int) string {
	switch size {
	case 1:
		return "char"
	case 2:
		return "short"
	}
	return "int"
}

func cast(ty string, e *csrc.Expr) *csrc.Expr {
	if e.Op == csrc.Cast && e.Text == ty {
		return e
	}
	return &csrc.Expr{Op: csrc.Cast, Text: ty, Kids: []*csrc.Expr{e}}
}

func (w *writer) pointer(v *value) bool { return v.size == 4 && v.typ.pointer() }

// integer is a value as a number.
func (w *writer) integer(v *value) *csrc.Expr {
	e := w.expr(v)
	if w.pointer(v) && v.kind != constant {
		return cast("int", e)
	}
	return e
}

func (w *writer) paramName(i int64) string {
	if w.method {
		if i == 0 {
			return "this"
		}
		i--
	}
	return "p" + strconv.FormatInt(i+1, 10)
}

// narrow is the size a parameter is read in when it is never read whole.
func (w *writer) narrow(i int) int {
	if w.whole[i] {
		return 4
	}
	size := 0
	for s := range w.read[i] {
		size = max(size, s)
	}
	if size == 0 {
		return 4
	}
	return size
}

func literal(v *value) *csrc.Expr {
	n := v.signedNumber()
	text := strconv.FormatInt(n, 10)
	switch {
	case n >= 10:
		text = "0x" + strconv.FormatInt(n, 16)
	case n <= -10:
		return csrc.Un("-", csrc.Num("0x"+strconv.FormatInt(-n, 16)))
	case n < 0:
		return csrc.Un("-", csrc.Num(strconv.FormatInt(-n, 10)))
	}
	return csrc.Num(text)
}

func (w *writer) unsigned(v *value) bool {
	if v.kind == variable {
		return v.size < 4 && !w.signs[v.num]
	}
	if v.kind != load || v.op == "raw" {
		return false
	}
	if v.a == nil {
		g := w.globals[uint32(v.num)] //nolint:gosec // G115: an address
		return g != nil && g.noSign()
	}
	if v.b == nil {
		f := v.a.typ.find().fields[int(v.num)]
		return f != nil && f.noSign()
	}
	return false
}

func (w *writer) expr(v *value) *csrc.Expr {
	switch v.kind {
	case variable:
		return csrc.N("v" + strconv.FormatInt(v.num, 10))
	case stepped:
		return &csrc.Expr{Op: csrc.Post, Text: v.op + v.op, Kids: []*csrc.Expr{w.expr(v.a)}}
	case parameter:
		w.whole[int(v.num)] = true
		return csrc.N(w.paramName(v.num))
	case constant:
		return literal(v)
	case global:
		e := csrc.Un("&", csrc.N(fmt.Sprintf("g_%08x", v.num)))
		if w.pointer(v) {
			return cast(w.tag(v.typ)+" *", e)
		}
		return cast("int", e)
	case function:
		return cast("int", csrc.N(fmt.Sprintf("fn_%08x", v.num)))
	case frame:
		return w.frameAddress(v)
	case load:
		return w.memory(v)
	case operation:
		return w.operation(v)
	case unary:
		return csrc.Un(v.op, w.integer(v.a))
	case extend:
		if v.size == 8 {
			return w.integer(v.a)
		}
		if v.a.kind == compare || v.a.kind == truth {
			return w.expr(v.a)
		}
		if v.a.kind == load || v.a.kind == variable || v.a.kind == invoke {
			if v.op == anySign || w.unsigned(v.a) == !v.signed {
				return w.expr(v.a)
			}
		}
		if t := v.a; t.kind == truncate && t.a.kind == parameter && w.narrow(int(t.a.num)) == t.size && v.signed {
			return csrc.N(w.paramName(t.a.num))
		}
		ty := plainType(v.a.size)
		if !v.signed {
			ty = "unsigned " + ty
		}
		return cast(ty, w.integer(v.a))
	case truncate:
		if v.a.kind == extend && v.a.a.size == v.size {
			return w.expr(v.a.a)
		}
		if v.a.kind == parameter {
			if e := csrc.N(w.paramName(v.a.num)); w.narrow(int(v.a.num)) == v.size {
				return e
			} else if !w.pointer(v.a) {
				return cast(plainType(v.size), e)
			}
			return cast(plainType(v.size), cast("int", csrc.N(w.paramName(v.a.num))))
		}
		return cast(plainType(v.size), w.integer(v.a))
	case compare:
		return w.comparison(v)
	case truth:
		return w.bit(v)
	case invoke:
		return w.call(v)
	case length:
		return &csrc.Expr{Op: csrc.Call, Kids: []*csrc.Expr{csrc.N("strlen"), cast("const char *", w.expr(v.a))}}
	case library:
		if v.op == structCopy {
			size := v.args[2].num
			tag := fmt.Sprintf("C%d", size)
			w.copies[int(size)] = true
			side := func(a *value) *csrc.Expr {
				return &csrc.Expr{Op: csrc.Unary, Text: "*", Kids: []*csrc.Expr{cast("struct "+tag+" *", w.expr(a))}}
			}
			return &csrc.Expr{Op: csrc.Binary, Text: "=", Kids: []*csrc.Expr{side(v.args[0]), side(v.args[1])}}
		}
		if v.op == floatCopy {
			side := func(a *value, size int64) *csrc.Expr {
				return &csrc.Expr{Op: csrc.Unary, Text: "*", Kids: []*csrc.Expr{cast(floats[size]+" *", w.expr(a))}}
			}
			return &csrc.Expr{Op: csrc.Binary, Text: "=", Kids: []*csrc.Expr{side(v.args[0], v.args[2].num), side(v.args[1], v.args[3].num)}}
		}
		e := &csrc.Expr{Op: csrc.Call, Kids: []*csrc.Expr{csrc.N(v.op)}}
		for i, a := range v.args {
			x := w.expr(a)
			switch {
			case v.op == "strcpy" || v.op == "strcmp":
				x = cast("char *", x)
			case i == 0 || i == 1 && v.op != "memset":
				x = cast("void *", x)
			default:
				x = w.integer(a)
			}
			e.Kids = append(e.Kids, x)
		}
		return e
	}
	refuse("a value that cannot be written")
	return nil
}

func (w *writer) frameAddress(v *value) *csrc.Expr {
	if v.num >= 4 {
		i := int64(w.nreg) + (v.num-4)/4
		if (v.num-4)%4 != 0 || int(i) >= len(w.params) {
			refuse("an address outside the frame")
		}
		return cast("int", csrc.Un("&", csrc.N(w.paramName(i))))
	}
	o, ok := w.loc(int(v.num))
	if !ok {
		refuse("an address outside the frame")
	}
	e := csrc.Un("&", csrc.N(locName(o)))
	if d := v.num - int64(o); d != 0 {
		return csrc.Bin("+", cast("int", e), csrc.Num(strconv.FormatInt(d, 10)))
	}
	return e
}

func locName(o int) string { return "loc" + strconv.Itoa(-o) }

func (w *writer) memory(v *value) *csrc.Expr {
	ty := plainType(v.size)
	if v.op == "raw" {
		var at *csrc.Expr
		if v.num != 0 {
			at = csrc.Bin("+", cast("char *", w.expr(v.a)), csrc.Num(strconv.FormatInt(v.num, 10)))
			if v.num < 0 {
				at = csrc.Bin("-", cast("char *", w.expr(v.a)), csrc.Num(strconv.FormatInt(-v.num, 10)))
			}
		} else {
			at = w.expr(v.a)
		}
		return csrc.Un("*", cast(ty+" *", at))
	}
	if v.a == nil {
		g := csrc.N(fmt.Sprintf("g_%08x", v.num))
		if v.b != nil {
			return &csrc.Expr{Op: csrc.Index, Kids: []*csrc.Expr{g, w.integer(v.b)}}
		}
		if w.arrays[uint32(v.num)] { //nolint:gosec // G115: an address
			return &csrc.Expr{Op: csrc.Index, Kids: []*csrc.Expr{g, csrc.Num("0")}}
		}
		return g
	}
	if v.b != nil {
		i := w.integer(v.b)
		if d := v.num / int64(v.size); d > 0 {
			i = csrc.Bin("+", i, csrc.Num(strconv.FormatInt(d, 10)))
		} else if d < 0 {
			i = csrc.Bin("-", i, csrc.Num(strconv.FormatInt(-d, 10)))
		}
		return &csrc.Expr{Op: csrc.Index, Kids: []*csrc.Expr{cast(ty+" *", w.expr(v.a)), i}}
	}
	if unnamed(v) {
		if v.num == 0 {
			return csrc.Un("*", cast(ty+" *", w.expr(v.a)))
		}
		return csrc.Un("*", cast(ty+" *", csrc.Bin("+", cast("char *", w.expr(v.a)), csrc.Num(strconv.FormatInt(v.num, 10)))))
	}
	name := "f" + strconv.FormatInt(v.num, 16)
	if v.a.kind == frame && v.a.num < 4 {
		if o, ok := w.loc(int(v.a.num)); ok && int64(o) == v.a.num {
			return &csrc.Expr{Op: csrc.Dot, Text: name, Kids: []*csrc.Expr{csrc.N(locName(o))}}
		}
	}
	b := w.expr(v.a)
	if w.untyped(v.a) || v.a.kind == constant || v.a.kind == operation || v.a.kind == unary || v.a.kind == function || v.a.kind == extend {
		b = cast(w.tag(v.a.typ)+" *", b)
	}
	return &csrc.Expr{Op: csrc.Arrow, Text: name, Kids: []*csrc.Expr{b}}
}

// untyped reports whether the text of v says int although v points to something: a read of an array or of a place without a name.
func (w *writer) untyped(v *value) bool {
	if v.kind != load || v.a == nil {
		return v.kind == load && v.b != nil // an element of a global array
	}
	return v.op == "raw" || v.b != nil || unnamed(v)
}

// unnamed reports whether no member is what v reads: another one covers its place, a member there has another size, or it is where
// the table of virtual methods is.
func unnamed(v *value) bool {
	n := v.a.typ.find()
	f := n.fields[int(v.num)]
	return n.hidden(int(v.num)) || v.num < 4 && len(n.virtual) > 0 || f != nil && f.size != v.size
}

// inLine declares the functions that the compiler writes in line, as <string.h> does.
const inLine = `extern "C" int __cdecl strcmp(const char *, const char *);
extern "C" unsigned int __cdecl strlen(const char *);
extern "C" char *__cdecl strcpy(char *, const char *);
extern "C" void *__cdecl memcpy(void *, const void *, unsigned int);
extern "C" void *__cdecl memset(void *, int, unsigned int);
extern "C" int __cdecl memcmp(const void *, const void *, unsigned int);`

// maskOf is the condition c of a value that is all ones when c holds and zero otherwise, or nil.
func maskOf(m *value) *value {
	if m.kind == unary && m.op == "-" && m.a.kind == compare {
		return m.a
	}
	if m.kind == operation && (m.op == "-" && m.b.is(1) || m.op == "+" && m.b.is(-1)) && m.a.kind == compare {
		return opposite(m.a)
	}
	return nil
}

// chosen sees what a compiler makes of "c ? k : 0" and "c ? k : n": -(c) & k, with n added.
func (w *writer) chosen(v *value) *csrc.Expr {
	if v.kind != operation || w.pointer(v) && v.op != "&" {
		return nil
	}
	mask := maskOf
	other := func(x *value) *csrc.Expr { // the value chosen, a pointer as it is
		if w.pointer(v) && w.pointer(x) && x.kind != constant {
			return w.expr(x)
		}
		return w.integer(x)
	}
	choice := func(c *value, a, b *csrc.Expr) *csrc.Expr {
		if d := c.a; (c.op == "!=" || c.op == "==") && c.b.is(0) && d.kind == operation && d.op == "-" && d.b.kind == constant {
			c = &value{kind: compare, size: c.size, typ: c.typ, op: c.op, a: d.a, b: d.b} // x - 5 != 0: x != 5
		}
		return &csrc.Expr{Op: csrc.Cond, Kids: []*csrc.Expr{w.expr(c), a, b}}
	}
	if v.op == "&" {
		if c := mask(v.a); c != nil {
			return choice(c, other(v.b), csrc.Num("0"))
		}
		if c := mask(v.b); c != nil {
			return choice(c, other(v.a), csrc.Num("0"))
		}
		return nil
	}
	if v.op != "+" && v.op != "-" || v.b.kind != constant {
		return nil
	}
	n := v.b.signedNumber()
	if v.op == "-" {
		n = -n
	}
	if v.a.kind == operation && v.a.op == "&" && v.a.b.kind == constant {
		if c := mask(v.a.a); c != nil {
			return choice(c, literal(number(v.a.b.num+n, 4)), literal(number(n, 4)))
		}
	}
	if c := mask(v.a); c != nil && v.a.kind == unary {
		if n == 1 {
			return w.expr(opposite(c))
		}
		return choice(c, literal(number(n-1, 4)), literal(number(n, 4)))
	}
	return nil
}

func (w *writer) operation(v *value) *csrc.Expr {
	if e := w.chosen(v); e != nil {
		return e
	}
	a, b := w.integer(v.a), w.integer(v.b)
	if v.op == "&" && v.b.kind == constant && v.b.size < 4 && w.positive(v.a) {
		b = literal(number(v.b.num, 4))
	}
	var e *csrc.Expr
	switch v.op {
	case ">>u", "/u", "%u":
		e = csrc.Bin(v.op[:len(v.op)-1], cast("unsigned int", a), b)
	case "+", "-":
		op := v.op
		if n := v.b.signedNumber(); v.b.kind == constant && n < 0 && n > -1<<31 {
			op = map[string]string{"+": "-", "-": "+"}[op]
			b = literal(number(-n, v.b.size))
		}
		e = csrc.Bin(op, a, b)
	case "*", "&", "|", "^", "<<", ">>", "/", "%":
		e = csrc.Bin(v.op, a, b)
	case highProduct: // the steps of a division by a constant that did not finish
		refuse("a long multiplication")
	default:
		refuse("operator %s", v.op)
	}
	if w.pointer(v) {
		return cast(w.tag(v.typ)+" *", e)
	}
	return e
}

// bit writes one bit of a word as a bool. The word is never a byte: the compiler turns the bit of a byte back into a plain test.
func (w *writer) bit(v *value) *csrc.Expr {
	a := w.integer(v.a)
	switch {
	case v.a.size == 1 && v.a.kind == load:
		a = csrc.Un("*", cast("unsigned short *", csrc.Un("&", a)))
	case v.a.size < 4 && !w.unsigned(v.a):
		a = cast("unsigned short", a)
	case v.a.size == 4 && v.op == ">>u":
		a = cast("unsigned int", a)
	}
	return cast("bool", csrc.Bin("&", csrc.Bin(">>", a, csrc.Num(strconv.FormatInt(v.num, 10))), csrc.Num("1")))
}

func (w *writer) comparison(v *value) *csrc.Expr {
	a, b := v.a, v.b
	if b.is(0) && (v.op == "==" || v.op == "!=") {
		e := w.expr(a)
		if v.op == "==" {
			if a.kind == compare {
				return w.expr(opposite(a))
			}
			return csrc.Un("!", e)
		}
		if a.kind == operation || a.kind == compare || a.kind == unary || a.kind == truth {
			return e
		}
		return csrc.Bin("!=", e, csrc.Num("0"))
	}
	if n := len(v.op); v.op[n-1] == 'u' {
		ty := "unsigned " + plainType(a.size)
		right := cast(ty, w.integer(b))
		if b.kind == constant {
			right = csrc.Num(strconv.FormatInt(b.num, 10))
			if b.num>>31 == 1 {
				right.Text += "U"
			}
		}
		return csrc.Bin(v.op[:n-1], cast(ty, w.integer(a)), right)
	}
	if (v.op == "==" || v.op == "!=") && w.pointer(a) && w.pointer(b) {
		return csrc.Bin(v.op, w.expr(a), w.expr(b))
	}
	if b.kind == constant && b.size < 4 && w.positive(a) {
		return csrc.Bin(v.op, w.integer(a), literal(number(b.num, 4)))
	}
	return csrc.Bin(v.op, w.integer(a), w.integer(b))
}

// positive reports whether a byte or a word is never negative once it is an int: 0x83 in it is not -0x7d.
func (w *writer) positive(v *value) bool {
	switch {
	case v.size == 4:
		return false
	case v.kind == load || v.kind == variable:
		return w.unsigned(v)
	case v.kind == operation && v.op == "&":
		return w.positive(v.a) || w.positive(v.b)
	case v.kind == operation && (v.op == "|" || v.op == "^"):
		return w.positive(v.a) && w.positive(v.b)
	}
	return false
}

func (w *writer) call(v *value) *csrc.Expr {
	c := v.to
	args := v.args
	var callee *csrc.Expr
	switch {
	case c.member != nil:
		b := cast("class "+c.member.class+" *", w.expr(args[0]))
		callee = &csrc.Expr{Op: csrc.Arrow, Text: c.member.method, Kids: []*csrc.Expr{b}}
		e := &csrc.Expr{Op: csrc.Call, Kids: []*csrc.Expr{callee}}
		for i, a := range args[1:] {
			t, x := c.member.params[i], w.expr(a)
			if ref, ok := strings.CutSuffix(t, " &"); ok {
				x = &csrc.Expr{Op: csrc.Unary, Text: "*", Kids: []*csrc.Expr{cast(ref+" *", x)}}
			} else if t != "int" {
				x = cast(t, x)
			}
			e.Kids = append(e.Kids, x)
		}
		if t := c.member.ret; t != "int" && t != "void" {
			return cast("int", e)
		}
		return e
	case c.method:
		b := w.expr(args[0])
		if !w.pointer(args[0]) || args[0].kind == constant || w.untyped(args[0]) || b.Op == csrc.Cast && b.Text == "int" {
			b = cast(w.tag(c.args[0])+" *", b)
		}
		callee = &csrc.Expr{Op: csrc.Arrow, Text: c.methodName(), Kids: []*csrc.Expr{b}}
		args = args[1:]
	case c.pointer != nil:
		conv := ""
		if c.std {
			conv = "__stdcall "
		}
		ty := w.typeName(c.ret, c.retSize, false) + " (" + conv + "*)(" + w.types(c, 0) + ")"
		callee = cast(ty, w.expr(c.pointer))
	case c.name != "":
		callee = csrc.N(c.name)
	default:
		callee = csrc.N(fmt.Sprintf("fn_%08x", c.address))
	}
	e := &csrc.Expr{Op: csrc.Call, Kids: []*csrc.Expr{callee}}
	for _, a := range args {
		e.Kids = append(e.Kids, w.expr(a))
	}
	return e
}

func (c *callee) methodName() string {
	if c.virtual {
		return "vf" + strconv.Itoa(c.slot)
	}
	return fmt.Sprintf("fn_%08x", c.address)
}

func (w *writer) types(c *callee, from int) string {
	s := ""
	for i := from; i < len(c.args); i++ {
		if i > from {
			s += ", "
		}
		s += w.typeName(c.args[i], c.sizes[i], false)
	}
	if s == "" {
		return "void"
	}
	return s
}

func labelName(a uint32) string { return fmt.Sprintf("L%08x", a) }

func mentions(v, w *value) bool {
	if v == nil {
		return false
	}
	if v == w || v.kind == w.kind && (v.kind == variable || v.kind == parameter) && v.num == w.num {
		return true
	}
	if v.kind == variable {
		return false
	}
	if mentions(v.a, w) || mentions(v.b, w) {
		return true
	}
	for _, a := range v.args {
		if mentions(a, w) {
			return true
		}
	}
	return v.to != nil && v.to.pointer != nil && mentions(v.to.pointer, w)
}

func simple(e *csrc.Expr) *csrc.Stmt { return &csrc.Stmt{Kind: csrc.Simple, E: e} }

func (w *writer) statements(l []*stmt) []*csrc.Stmt {
	var out []*csrc.Stmt
	for _, s := range l {
		switch s.kind {
		case assignTo:
			out = append(out, w.assign(s.to, s.v))
		case perform:
			out = append(out, simple(w.expr(s.v)))
		case giveBack:
			r := &csrc.Stmt{Kind: csrc.Return}
			if s.v != nil {
				r.E = w.expr(s.v)
			}
			out = append(out, r)
		case jumpTo:
			out = append(out, &csrc.Stmt{Kind: csrc.Goto, Label: labelName(s.target)})
		case mark:
			out = append(out, &csrc.Stmt{Kind: csrc.Label, Label: labelName(s.target)})
		case branch:
			out = append(out, &csrc.Stmt{Kind: csrc.If, E: w.expr(s.v), Body: w.statements(s.body)})
		case choose:
			sw := &csrc.Stmt{Kind: csrc.Switch, E: w.integer(s.v)}
			for _, a := range s.when {
				for _, k := range a.values {
					sw.Body = append(sw.Body, &csrc.Stmt{Kind: csrc.Case, E: literal(number(k, 4))})
				}
				if a.other {
					sw.Body = append(sw.Body, &csrc.Stmt{Kind: csrc.Case})
				}
				sw.Body = append(sw.Body, w.statements(a.body)...)
			}
			out = append(out, sw)
		case together:
			// Assignments that happen at once: in an order in which none overwrites what another still reads.
			left := append([]pairing(nil), s.par...)
			for len(left) > 0 {
				at := -1
				for i, p := range left {
					free := true
					for j, q := range left {
						free = free && (i == j || !mentions(q.v, p.to))
					}
					if free {
						at = i
						break
					}
				}
				if at < 0 { // a circle: one value waits in a variable
					t := &csrc.Stmt{Kind: csrc.Decl, Type: w.typeName(left[0].to.typ, left[0].to.size, false), Label: fmt.Sprintf("t%d", w.temps)}
					w.temps++
					w.extra = append(w.extra, t)
					out = append(out, simple(csrc.Bin("=", csrc.N(t.Label), w.expr(left[0].v))))
					rest := w.statements([]*stmt{{kind: together, par: left[1:]}})
					out = append(append(out, rest...), simple(csrc.Bin("=", w.expr(left[0].to), csrc.N(t.Label))))
					break
				}
				out = append(out, w.assign(left[at].to, left[at].v))
				left = append(left[:at], left[at+1:]...)
			}
		}
	}
	return out
}

// assign writes to = v, as a compound assignment when v starts from to.
func (w *writer) assign(to, v *value) *csrc.Stmt {
	if from, width, in, ok := insertion(to, v); ok {
		if from > 0 {
			in = &value{kind: operation, size: 4, typ: &node{}, op: ">>", a: resized(in, 4), b: number(int64(from), 4)}
		}
		return simple(csrc.Bin("=", w.bitField(to, from, width), w.integer(in)))
	}
	left, right := w.expr(to), w.expr(v)
	if right.Op == csrc.Binary && right.Kids[0].Equal(left) && v.kind == operation && !w.pointer(to) {
		switch right.Text {
		case "+", "-", "*", "&", "|", "^", "<<", ">>":
			return simple(csrc.Bin(right.Text+"=", left, right.Kids[1]))
		}
	}
	return simple(csrc.Bin("=", left, right))
}

// insertion sees what a compiler makes of storing a value in a bit-field: ((old ^ new) & mask) ^ old, or old & ~mask | constant,
// where old is what the place holds. It gives the field and the value, which still stands at the field's place in the word.
func insertion(to, v *value) (from, width int, in *value, ok bool) {
	if to.kind != load || v.kind != operation {
		return 0, 0, nil, false
	}
	old := func(x *value) bool {
		for x.kind == extend || x.kind == truncate {
			x = x.a
		}
		return x.kind == load && same(x, to) || x.kind == variable && x.a != nil && same(x.a, to)
	}
	run := func(mask int64) (int, int) {
		m := uint32(mask) & (1<<(8*to.size) - 1) //nolint:gosec // G115: at most 32 bits
		if to.size == 4 {
			m = uint32(mask) //nolint:gosec // G115: 32 bits
		}
		if m == 0 {
			return 0, 0
		}
		a, n := bits.TrailingZeros32(m), bits.OnesCount32(m)
		if n >= 8*to.size || m>>a != 1<<n-1 {
			return 0, 0
		}
		return a, n
	}
	if v.op == "^" {
		for _, p := range [][2]*value{{v.a, v.b}, {v.b, v.a}} {
			and := p[0]
			if !old(p[1]) || and.kind != operation || and.op != "&" || and.b.kind != constant || and.a.kind != operation || and.a.op != "^" {
				continue
			}
			if from, width = run(and.b.num); width == 0 {
				return 0, 0, nil, false
			}
			switch x := and.a; {
			case old(x.a):
				return from, width, x.b, true
			case old(x.b):
				return from, width, x.a, true
			}
		}
	}
	if v.op == "|" && v.b.kind == constant && v.a.kind == operation && v.a.op == "&" && v.a.b.kind == constant && old(v.a.a) {
		if from, width = run(^v.a.b.num); width > 0 && v.b.num&v.a.b.num&(1<<(8*to.size)-1) == 0 {
			return from, width, v.b, true
		}
	}
	return 0, 0, nil, false
}

// same reports whether two reads are of one place, as far as their text says.
func same(a, b *value) bool {
	if a == nil || b == nil {
		return a == b
	}
	if a.kind == variable || b.kind == variable {
		return a.kind == b.kind && a.num == b.num || a.kind == load && b.a != nil && same(a, b.a) || b.kind == load && a.a != nil && same(a.a, b)
	}
	if a.kind != b.kind || a.size != b.size || a.num != b.num || a.op != b.op || a.scale != b.scale || len(a.args) != len(b.args) {
		return false
	}
	return a.kind != invoke && same(a.a, b.a) && same(a.b, b.b)
}

// bitField is the field of a word in memory, through a structure of bit-fields laid over it.
func (w *writer) bitField(at *value, from, width int) *csrc.Expr {
	name := fmt.Sprintf("Bits%d_%d_%d", 8*at.size, from, width)
	if w.bits[name] == nil {
		it := &csrc.Item{Kind: csrc.Struct, Head: "struct " + name}
		ty := "unsigned " + plainType(at.size)
		add := func(n string, k int) {
			if k > 0 {
				it.Members = append(it.Members, csrc.Var{Type: ty, Name: n, Suffix: " : " + strconv.Itoa(k)})
			}
		}
		add("low", from)
		add("b", width)
		add("high", 8*at.size-from-width)
		w.bits[name] = it
	}
	return &csrc.Expr{Op: csrc.Arrow, Text: "b", Kids: []*csrc.Expr{cast(name+" *", csrc.Un("&", w.memory(at)))}}
}

// file puts the source together: the function first, because writing it finds the types that need a declaration.
func (l *lifter) file(body []*stmt) *csrc.File {
	w := &writer{lifter: l, ids: map[*node]int{}, whole: map[int]bool{}, bits: map[string]*csrc.Item{}, copies: map[int]bool{}}
	w.statements(body) // once to see which parameters are used whole
	w.temps, w.extra = 0, nil
	fn := &csrc.Func{Name: fmt.Sprintf("fn_%08x", l.entry), Ret: "void"}
	if l.method {
		n := l.params[0].typ.find()
		if n.methods == nil {
			n.methods = map[uint32]*callee{}
		}
		n.methods[l.entry] = nil
		fn.Name = w.tag(n) + "::" + fn.Name
	} else if !l.p.fastcall && l.p.calls[l.entry].pops > 0 {
		fn.Conv = "__stdcall"
	}
	if l.o.Returns {
		fn.Ret = w.typeName(l.retType, 4, false)
		if l.retSize != 0 {
			fn.Ret = plainType(l.retSize)
		}
	}
	for i, p := range l.params {
		if l.method && i == 0 {
			continue
		}
		fn.Params = append(fn.Params, csrc.Var{Type: w.typeName(p.typ, w.narrow(i), false), Name: w.paramName(int64(i))})
	}
	code := w.statements(body)
	for _, v := range l.order {
		fn.Body = append(fn.Body, &csrc.Stmt{Kind: csrc.Decl, Type: w.typeName(v.typ, v.size, w.unsigned(v)), Label: "v" + strconv.FormatInt(v.num, 10)})
	}
	fn.Body = append(fn.Body, w.extra...)
	var locs []int
	for o := range l.locs {
		locs = append(locs, o)
	}
	sort.Ints(locs)
	for i, o := range locs {
		end := 0
		if i+1 < len(locs) {
			end = locs[i+1]
		}
		n := l.locType(o).find()
		if n.size = max(n.size, end-o); len(n.fields) == 0 {
			n.fields = map[int]*field{0: {size: min(4, end-o), typ: &node{}}}
			if end-o == 3 {
				n.fields[0].size = 1
			}
		}
		fn.Body = append(fn.Body, &csrc.Stmt{Kind: csrc.Decl, Type: w.tag(n), Label: locName(o)})
	}
	fn.Body = append(fn.Body, code...)
	f := &csrc.File{Func: fn, Words: l.words}
	var after []*csrc.Item
	var addresses []uint32
	for a := range l.globals {
		addresses = append(addresses, a)
	}
	sort.Slice(addresses, func(i, j int) bool { return addresses[i] < addresses[j] })
	for _, a := range addresses {
		g := l.globals[a]
		v := csrc.Var{Type: w.typeName(g.typ, max(g.size, 0), g.noSign()), Name: fmt.Sprintf("g_%08x", a)}
		if l.arrays[a] {
			v.Suffix = "[]"
		}
		after = append(after, &csrc.Item{Kind: csrc.Global, Head: "extern ", V: v})
	}
	var keys []string
	for k := range l.callees {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	declared := map[string]bool{fmt.Sprintf("fn_%08x", l.entry): true}
	fewest, most := map[string]int{}, map[string]int{}
	for _, c := range l.callees {
		if c.name != "" {
			if n, ok := fewest[c.name]; !ok || len(c.args) < n {
				fewest[c.name] = len(c.args)
			}
			most[c.name] = max(most[c.name], len(c.args))
		}
	}
	for _, k := range keys {
		c := l.callees[k]
		if c.member != nil || c.method || c.pointer != nil || c.address == l.entry {
			continue
		}
		it := &csrc.Item{Kind: csrc.Proto, Ret: w.typeName(c.ret, c.retSize, false), V: csrc.Var{Name: c.name}, Text: "(" + w.types(c, 0) + ");"}
		if c.name == "" {
			it.V.Name = fmt.Sprintf("fn_%08x", c.address)
		} else {
			it.Head = `extern "C" __declspec(dllimport) `
			if n := fewest[c.name]; n < most[c.name] && !c.std { // printf and the like: C has one declaration for all calls
				it.Text = "(" + strings.Repeat("int, ", n) + "...);"
				if declared[c.name] {
					continue
				}
			}
		}
		if c.std {
			it.Conv = "__stdcall"
		} else if c.name != "" && l.p.fastcall {
			it.Conv = "__cdecl" // the switch that makes the program's own functions __fastcall must not change a library's
		}
		if key := it.V.Name + it.Text; !declared[key] {
			declared[key], declared[it.V.Name] = true, true
			after = append(after, it)
		}
	}
	// functions whose address is taken
	var named func(e *csrc.Expr)
	named = func(e *csrc.Expr) {
		if e == nil {
			return
		}
		if e.Op == csrc.Name && len(e.Text) == 11 && e.Text[:3] == "fn_" && !declared[e.Text] {
			declared[e.Text] = true
			after = append(after, &csrc.Item{Kind: csrc.Proto, Ret: "void", V: csrc.Var{Name: e.Text}, Text: "(void);"})
		}
		for _, k := range e.Kids {
			named(k)
		}
	}
	var walk func(l []*csrc.Stmt)
	walk = func(l []*csrc.Stmt) {
		for _, s := range l {
			named(s.E)
			walk(s.Body)
		}
	}
	walk(fn.Body)
	if l.strings {
		text := "#include <string.h>"
		for _, c := range l.callees {
			if strings.HasPrefix(c.name, "str") || strings.HasPrefix(c.name, "_str") || strings.HasPrefix(c.name, "mem") || strings.HasPrefix(c.name, "wcs") {
				text = inLine // the header declares the import with other types than the draft
			}
		}
		f.Items = append(f.Items, &csrc.Item{Kind: csrc.Raw, Text: text})
	}
	var sizes []int
	for size := range w.copies {
		sizes = append(sizes, size)
	}
	sort.Ints(sizes)
	for _, size := range sizes {
		member := fmt.Sprintf("char b[%d]", size)
		if size%4 == 0 {
			member = fmt.Sprintf("int f[%d]", size/4)
		}
		f.Items = append(f.Items, &csrc.Item{Kind: csrc.Raw, Text: fmt.Sprintf("struct C%d { %s; };", size, member)})
	}
	var structs []*csrc.Item
	for i := 0; i < len(w.queue); i++ { // writing one can name another
		structs = append(structs, w.structure(w.queue[i], fn))
	}
	for i := range w.queue {
		f.Items = append(f.Items, &csrc.Item{Kind: csrc.Raw, Text: fmt.Sprintf("typedef struct S%d S%d;", i+1, i+1)}) // so that a C compiler takes the name alone too
	}
	var fields []string
	for name := range w.bits {
		fields = append(fields, name)
	}
	sort.Strings(fields)
	for _, name := range fields {
		f.Items = append(f.Items, w.bits[name])
	}
	f.Items = append(f.Items, l.importedClasses()...)
	f.Items = append(append(f.Items, structs...), after...)
	f.Convert()
	return f
}

// importedClasses declares every class whose imported members the function calls, after the names their types use.
func (l *lifter) importedClasses() []*csrc.Item {
	members := map[string][]*memberImport{}
	named := map[string]string{} // name -> class or struct
	for _, c := range l.callees {
		m := c.member
		if m == nil {
			continue
		}
		members[m.class] = append(members[m.class], m)
		named[m.class] = "class"
	}
	for _, list := range members {
		for _, m := range list {
			for _, t := range append([]string{m.ret}, m.params...) {
				if f := strings.Fields(strings.TrimPrefix(t, "const ")); len(f) > 1 && (f[0] == "class" || f[0] == "struct") && named[f[1]] == "" {
					named[f[1]] = f[0]
				}
			}
		}
	}
	names := make([]string, 0, len(named))
	for n := range named {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []*csrc.Item
	for _, n := range names {
		out = append(out, &csrc.Item{Kind: csrc.Raw, Text: named[n] + " " + n + ";"})
	}
	for _, n := range names {
		list := members[n]
		if list == nil {
			continue
		}
		sort.Slice(list, func(i, j int) bool {
			return list[i].method+strings.Join(list[i].params, ",") < list[j].method+strings.Join(list[j].params, ",")
		})
		// A class and a struct differ only in the names of types that point to them, and those come from the forward
		// declarations above; public members of a struct declare the same symbols as public members of a class.
		it := &csrc.Item{Kind: csrc.Struct, Head: named[n] + " __declspec(dllimport) " + n}
		seen := ""
		for _, m := range list {
			params := strings.Join(m.params, ", ")
			if params == "" {
				params = "void"
			}
			decl := m.ret + " " + m.method + "(" + params + ")"
			if decl != seen {
				it.Members, seen = append(it.Members, csrc.Var{Raw: decl}), decl
			}
		}
		if named[n] == "class" {
			it.Members[0].Raw = "public: " + it.Members[0].Raw
		}
		out = append(out, it)
	}
	return out
}

func (w *writer) structure(n *node, own *csrc.Func) *csrc.Item {
	it := &csrc.Item{Kind: csrc.Struct, Head: "struct " + w.tag(n)}
	var offs []int
	for o := range n.fields {
		offs = append(offs, o)
	}
	sort.Ints(offs)
	at := 0
	if len(n.virtual) > 0 {
		last := 0
		for k := range n.virtual {
			last = max(last, k)
		}
		for k := 0; k <= last; k++ {
			v := csrc.Var{Raw: "virtual void vf" + strconv.Itoa(k) + "(void)"}
			if c := n.virtual[k]; c != nil {
				v.Raw = "virtual " + csrc.Var{Type: w.typeName(c.ret, c.retSize, false), Name: c.methodName()}.String() + "(" + w.types(c, 1) + ")"
			}
			it.Members = append(it.Members, v)
		}
		at = 4
	}
	fill := func(to int) {
		for at < to {
			size := 1
			if at%4 == 0 && to-at >= 4 {
				size = 4
			} else if at%2 == 0 && to-at >= 2 {
				size = 2
			}
			v := csrc.Var{Type: plainType(size), Name: "unk" + strconv.FormatInt(int64(at), 16)}
			if k := (to - at) / 4; size == 4 && k > 8 {
				v.Suffix, size = "["+strconv.Itoa(k)+"]", 4*k
			}
			it.Members = append(it.Members, v)
			at += size
		}
	}
	for _, o := range offs {
		f := n.fields[o]
		if o < at {
			continue // read through a pointer to it
		}
		fill(o)
		it.Members = append(it.Members, csrc.Var{Type: w.typeName(f.typ, f.size, f.noSign()), Name: "f" + strconv.FormatInt(int64(o), 16)})
		at = o + f.size
	}
	if n.size > 1<<14 {
		refuse("a very large local")
	}
	fill(n.size)
	var ms []uint32
	for a := range n.methods {
		ms = append(ms, a)
	}
	sort.Slice(ms, func(i, j int) bool { return ms[i] < ms[j] })
	for _, a := range ms {
		name := fmt.Sprintf("fn_%08x", a)
		if c := n.methods[a]; a != w.entry && c != nil {
			it.Members = append(it.Members, csrc.Var{Raw: csrc.Var{Type: w.typeName(c.ret, c.retSize, false), Name: name}.String() + "(" + w.types(c, 1) + ")"})
		} else {
			params := ""
			for i, p := range own.Params {
				if i > 0 {
					params += ", "
				}
				params += p.Type
			}
			if params == "" {
				params = "void"
			}
			it.Members = append(it.Members, csrc.Var{Raw: csrc.Var{Type: own.Ret, Name: name}.String() + "(" + params + ")"})
		}
	}
	return it
}

// Draft writes the function at entry as C, in every way the options allow, without duplicates. When it cannot read something,
// the error says what, and what it returns are rough drafts with a variable that nothing sets in each such place, if any.
func (p *Program) Draft(entry uint32) ([]*csrc.File, error) {
	var out []*csrc.File
	var why error
	seen := map[string]bool{}
	for _, o := range []Options{{Returns: true}, {}, {Returns: true, Repeat: true}, {Repeat: true}} {
		f, err := p.one(entry, o)
		if err != nil {
			if why == nil {
				why = err
			}
			continue
		}
		ways := []*csrc.File{f}
		if n, ok := p.newExpressions(entry, f); ok {
			ways = []*csrc.File{n, f}
		}
		for _, f := range ways {
			if t := f.String(); !seen[t] {
				seen[t] = true
				out = append(out, f)
			}
		}
	}
	if len(out) > 0 {
		return out, nil
	}
	for _, o := range []Options{{Returns: true, Rough: true}, {Rough: true}} {
		if f, err := p.one(entry, o); err == nil {
			out = append(out, f)
		}
	}
	return out, why
}

func (p *Program) one(entry uint32, o Options) (f *csrc.File, err error) {
	l, body, err := p.lift(entry, o)
	if err != nil {
		return nil, err
	}
	defer func() {
		if r := recover(); r != nil {
			e, ok := r.(errRefused)
			if !ok {
				panic(r)
			}
			f, err = nil, e
		}
	}()
	return l.file(body), nil
}
