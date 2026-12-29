package permute

import (
	"slices"
	"strconv"
	"strings"

	"reddington/internal/csrc"
)

// The rewrites here came out of functions that the search had left with every other change made. Each says something
// that the code of the function alone does not tell.

// protos lists the prototypes that keep picks out and that the function calls.
func (c *change) protos(keep func(*csrc.Item) bool) []*csrc.Item {
	called := map[string]bool{}
	for _, s := range c.allSlots() {
		if e := *s.at; e.Op == csrc.Call && e.Kids[0].Op == csrc.Name {
			called[e.Kids[0].Text] = true
		}
	}
	var out []*csrc.Item
	for _, it := range c.f.Items {
		if it.Kind == csrc.Proto && called[it.V.Name] && it.V.Name != c.f.Func.Name && !strings.Contains(it.Text, "...") && keep(it) {
			out = append(out, it)
		}
	}
	return out
}

// calls lists the calls of a function by its name.
func (c *change) calls(name string) []*csrc.Expr {
	var out []*csrc.Expr
	for _, s := range c.allSlots() {
		if e := *s.at; e.Op == csrc.Call && e.Kids[0].Op == csrc.Name && e.Kids[0].Text == name {
			out = append(out, e)
		}
	}
	return out
}

// numeral is the value of a number, which may stand behind a minus.
func numeral(e *csrc.Expr) (int64, bool) {
	e = uncast(e)
	if e.Op == csrc.Unary && e.Text == "-" {
		n, ok := numeral(e.Kids[0])
		return -n, ok
	}
	if e.Op != csrc.Number {
		return 0, false
	}
	n, err := strconv.ParseInt(e.Text, 0, 64)
	return n, err == nil
}

func params(types []string) string { return "(" + strings.Join(types, ", ") + ");" }

// argumentType gives a parameter of a function that is called another plain type. A char goes to its function as it
// lies in memory; an int made of one is widened first.
func argumentType(c *change) bool {
	type at struct {
		it *csrc.Item
		i  int
	}
	var all []at
	for _, it := range c.protos(func(*csrc.Item) bool { return true }) {
		for i, t := range it.ParamTypes() {
			if plain(t) {
				all = append(all, at{it, i})
			}
		}
	}
	if len(all) == 0 {
		return false
	}
	p := all[c.r.Intn(len(all))]
	types := p.it.ParamTypes()
	types[p.i] = plainTypes[c.r.Intn(len(plainTypes))]
	p.it.Text = params(types)
	for _, e := range c.calls(p.it.V.Name) { // a cast to what the parameter was says nothing now
		if a := e.Kids[1:]; p.i < len(a) && a[p.i].Op == csrc.Cast && plain(a[p.i].Text) {
			a[p.i] = a[p.i].Kids[0]
		}
	}
	return true
}

// whole is the 64-bit value whose halves are lo and hi, or nil.
func whole(lo, hi *csrc.Expr) *csrc.Expr {
	lo, hi = uncast(lo), uncast(hi)
	if l, ok := numeral(lo); ok {
		if h, ok := numeral(hi); ok && (h == 0 && l >= 0 || h == -1 && l < 0) {
			return lo
		}
		return nil
	}
	if hi.Op == csrc.Binary && hi.Text == ">>" && hi.Kids[1].Op == csrc.Number && uncast(hi.Kids[0]).Equal(lo) {
		if n, ok := numeral(hi.Kids[1]); ok && n == 32 {
			return lo
		}
	}
	return nil
}

// wideArgument makes one 64-bit argument of two. Such an argument goes on the stack even where a register is free, so
// the code of the call shows that the two belong together. A draft takes the register that is passed over for an
// argument, so the one in front of the two may have to go.
func wideArgument(c *change) bool {
	type at struct {
		it *csrc.Item
		i  int
	}
	var all []at
	for _, it := range c.protos(func(it *csrc.Item) bool { return len(it.ParamTypes()) > 1 }) {
		types := it.ParamTypes()
	next:
		for i := 0; i+1 < len(types); i++ {
			if !plain(types[i]) || !plain(types[i+1]) {
				continue
			}
			for _, e := range c.calls(it.V.Name) {
				if a := e.Kids[1:]; len(a) != len(types) || whole(a[i], a[i+1]) == nil {
					continue next
				}
			}
			all = append(all, at{it, i})
		}
	}
	if len(all) == 0 {
		return false
	}
	p := all[c.r.Intn(len(all))]
	types := p.it.ParamTypes()
	for _, e := range c.calls(p.it.V.Name) {
		kids := append([]*csrc.Expr{}, e.Kids[:p.i+1]...)
		e.Kids = append(append(kids, whole(e.Kids[p.i+1], e.Kids[p.i+2])), e.Kids[p.i+3:]...)
	}
	types[p.i] = []string{"__int64", "unsigned __int64"}[c.r.Intn(2)]
	types = append(types[:p.i+1], types[p.i+2:]...)
	if p.i == 2 && c.one(2) {
		types = append(types[:1], types[2:]...)
		for _, e := range c.calls(p.it.V.Name) {
			e.Kids = append(append([]*csrc.Expr{}, e.Kids[:2]...), e.Kids[3:]...)
		}
	}
	p.it.Text = params(types)
	if p.it.Conv != "" && c.one(2) { // it was read off the arguments on the stack
		p.it.Conv = ""
	}
	return true
}

// ownParameter: a local that nothing gives a value, and whose address is taken, was the parameter itself.
func ownParameter(c *change) bool {
	given := map[string]bool{}
	for _, s := range c.allSlots() {
		if e := *s.at; e.Assigns() || e.Op == csrc.Post || e.Op == csrc.Unary && (e.Text == "++" || e.Text == "--") {
			if k := e.Kids[0]; k.Op == csrc.Name {
				given[k.Text] = true
			}
		}
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		return s.Kind == csrc.Decl && s.E == nil && s.Suffix == "" && plain(s.Type) && !given[s.Label] && c.mentions(s.Label) > 0
	})
	if !ok {
		return false
	}
	var ps []*csrc.Var
	for i := range c.f.Func.Params {
		if v := &c.f.Func.Params[i]; plain(v.Type) && c.mentions(v.Name) == 0 {
			ps = append(ps, v)
		}
	}
	if len(ps) == 0 || strings.Contains(c.f.Func.Name, "::") {
		return false
	}
	v, s := ps[c.r.Intn(len(ps))], p.stmt()
	v.Type = s.Type
	p.replace(1)
	c.rename(s.Label, v.Name)
	c.dropOwnPrototype()
	return true
}

// returnValue makes a function that returns nothing return 0 or 1 where it leaves, and one that returns a value
// nothing: a draft takes what is left in eax for the result.
func returnValue(c *change) bool {
	fn := c.f.Func
	if strings.Contains(fn.Name, "::") || fn.Ret == "" {
		return false
	}
	var v *csrc.Expr
	if fn.Ret == "void" {
		v = csrc.Num(strconv.Itoa(c.r.Intn(2)))
	}
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.Return {
			continue
		}
		if e := s.E; v == nil && e != nil && acts(e) { // what it does is still done
			s.E = nil
			p.insert(0, &csrc.Stmt{Kind: csrc.Simple, E: e})
			continue
		}
		s.E = v
	}
	fn.Ret = "void"
	if v != nil {
		if l := last(fn.Body); l == nil || l.Kind != csrc.Return {
			fn.Body = append(fn.Body, &csrc.Stmt{Kind: csrc.Return, E: v})
		}
		fn.Ret = "int"
	}
	c.dropOwnPrototype()
	return true
}

// returnObject: a function that returns nothing returns its object, or one of its parameters. A constructor, an assignment
// and a function that fills what it is handed all leave it in eax, and a decompiler types them void.
func returnObject(c *change) bool {
	fn := c.f.Func
	if fn.Ret != "void" {
		return false
	}
	var names []string
	class, member, isMember := strings.Cut(fn.Name, "::")
	if isMember && class != "" {
		names = append(names, "this")
	}
	for _, p := range fn.Params {
		if strings.HasSuffix(p.Type, "*") || plain(p.Type) {
			names = append(names, p.Name)
		}
	}
	if len(names) == 0 {
		return false
	}
	name := names[0] // the object first: it is what is returned most
	if c.one(3) {
		name = names[c.r.Intn(len(names))]
	}
	value := &csrc.Expr{Op: csrc.Cast, Text: "int", Kids: []*csrc.Expr{csrc.N(name)}}
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Return {
			if s.E != nil {
				return false
			}
			s.E = value.Clone()
		}
	}
	if l := last(fn.Body); l == nil || l.Kind != csrc.Return {
		fn.Body = append(fn.Body, &csrc.Stmt{Kind: csrc.Return, E: value})
	}
	fn.Ret = "int"
	if isMember {
		for _, it := range c.f.Items {
			for j := range it.Members {
				if m := &it.Members[j]; strings.HasPrefix(m.Raw, "void ") && strings.Contains(m.Raw, " "+member+"(") {
					m.Raw = "int " + strings.TrimPrefix(m.Raw, "void ")
				}
			}
		}
	}
	c.dropOwnPrototype()
	return true
}

// acts reports whether working an expression out does something.
func acts(e *csrc.Expr) bool {
	if e.Op == csrc.Call || e.Op == csrc.Post || e.Assigns() || e.Op == csrc.Unary && (e.Text == "++" || e.Text == "--") {
		return true
	}
	for _, k := range e.Kids {
		if acts(k) {
			return true
		}
	}
	return false
}

// dropOwnPrototype takes away an older prototype of the function itself, which would disagree with a changed one.
func (c *change) dropOwnPrototype() {
	for _, it := range c.f.Items {
		if it.Kind == csrc.Proto && it.V.Name == c.f.Func.Name {
			it.Kind, it.Text = csrc.Raw, ""
		}
	}
}

// chooseValue: "((a != 3) - 1 & -4) + 6" is what a compiler makes of "a != 3 ? 6 : 2".
func chooseValue(c *change) bool {
	split := func(e *csrc.Expr) (test *csrc.Expr, yes, no int64, ok bool) {
		e = uncast(e)
		var base int64
		if e.Op == csrc.Binary && (e.Text == "+" || e.Text == "-") {
			n, isNumber := numeral(e.Kids[1])
			if m := uncast(e.Kids[0]); isNumber && m.Op == csrc.Binary && m.Text == "&" {
				if e.Text == "-" {
					n = -n
				}
				base, e = n, m
			}
		}
		if e.Op != csrc.Binary || e.Text != "&" {
			return nil, 0, 0, false
		}
		mask, isNumber := numeral(e.Kids[1])
		m := uncast(e.Kids[0])
		if !isNumber {
			return nil, 0, 0, false
		}
		all := m.Op == csrc.Binary && m.Text == "-" && m.Kids[1].Op == csrc.Number && m.Kids[1].Text == "1" // 0 - 1 is every bit
		none := m.Op == csrc.Unary && m.Text == "-"
		if !all && !none {
			return nil, 0, 0, false
		}
		t := uncast(m.Kids[0])
		for t.Op == csrc.Binary && t.Text == "=" { // a value kept on the way
			t = uncast(t.Kids[1])
		}
		if t.Op == csrc.Binary && opposite[t.Text] == "" || t.Op != csrc.Binary && (t.Op != csrc.Unary || t.Text != "!") {
			return nil, 0, 0, false
		}
		if all {
			return t, base, base + mask, true
		}
		return t, base + mask, base, true
	}
	s, ok := c.pickSlot(func(s slot) bool { _, _, _, ok := split(*s.at); return ok && !s.stored })
	if !ok {
		return false
	}
	t, yes, no, _ := split(*s.at)
	if c.one(2) {
		t, yes, no = not(t), no, yes
	}
	num := func(n int64) *csrc.Expr { return csrc.Num(strconv.FormatInt(n, 10)) }
	*s.at = &csrc.Expr{Op: csrc.Cond, Kids: []*csrc.Expr{t.Clone(), num(yes), num(no)}}
	return true
}

// testCopy: "while (p) { q = p; p = p->next; f(q); }" keeps the copy in its test: "while ((q = p) != 0) { p = p->next;
// f(q); }".
func testCopy(c *change) bool {
	copied := func(p place) (string, string, *csrc.Expr) { // the copy, what it is of, and where it is made inside another expression
		s := p.stmt()
		if s.Kind != csrc.While && s.Kind != csrc.For || s.E == nil || len(s.Body) == 0 {
			return "", "", nil
		}
		t := uncast(s.E)
		if t.Op == csrc.Binary && t.Text == "!=" && uncast(t.Kids[1]).Op == csrc.Number && uncast(t.Kids[1]).Text == "0" {
			t = uncast(t.Kids[0])
		}
		if t.Op != csrc.Name {
			return "", "", nil
		}
		for _, k := range slots(place{&s.Body, 0}) {
			if e := *k.at; e.Op == csrc.Binary && e.Text == "=" && e.Kids[0].Op == csrc.Name && e.Kids[0].Text != t.Text && c.local(e.Kids[0].Text) != nil {
				if v := uncast(e.Kids[1]); v.Op == csrc.Name && v.Text == t.Text {
					return e.Kids[0].Text, t.Text, e
				}
			}
		}
		return "", "", nil
	}
	p, ok := c.pick(c.places(), func(p place) bool { _, _, e := copied(p); return e != nil })
	if !ok {
		return false
	}
	s := p.stmt()
	q, x, e := copied(p)
	s.E = csrc.Bin("!=", csrc.Bin("=", csrc.N(q), csrc.N(x)), csrc.Num("0"))
	switch {
	case s.Body[0].E == e:
		s.Body = s.Body[1:]
	case c.one(2):
		*e = *csrc.N(x)
	default:
		*e = *csrc.N(q)
	}
	return true
}

// readStored: what was stored in memory is read back from there where its name was used.
func readStored(c *change) bool {
	memory := func(e *csrc.Expr) bool {
		return e.Op == csrc.Arrow || e.Op == csrc.Index || e.Op == csrc.Unary && e.Text == "*" || e.Op == csrc.Name && strings.HasPrefix(e.Text, "g_")
	}
	stored := func(p place) (to, v *csrc.Expr) {
		s := p.stmt()
		if s.Kind != csrc.Simple || s.E.Op != csrc.Binary || s.E.Text != "=" || !memory(s.E.Kids[0]) {
			return nil, nil
		}
		if v := uncast(s.E.Kids[1]); v.Op == csrc.Name && (c.local(v.Text) != nil || c.param(v.Text) != nil) {
			return s.E.Kids[0], v
		}
		return nil, nil
	}
	uses := func(p place) []slot {
		to, v := stored(p)
		var out []slot
		for i := p.at + 1; to != nil && i < len(*p.list); i++ {
			if x, _, ok := set((*p.list)[i]); ok && x == v.Text {
				break
			}
			for _, s := range slots(place{p.list, i}) {
				if !s.stored && (*s.at).Equal(v) {
					out = append(out, s)
				}
			}
		}
		return out
	}
	p, ok := c.pick(c.places(), func(p place) bool { return len(uses(p)) > 0 })
	if !ok {
		return false
	}
	to, _ := stored(p)
	at := uses(p)
	if !c.one(2) {
		at = at[:1]
	}
	for _, s := range at {
		*s.at = to.Clone()
	}
	return true
}

// stepParameter: "v = p + e;" is "p += e;" when nothing reads p behind it, and v is p from there on.
func stepParameter(c *change) bool {
	of := func(p place) (string, string, *csrc.Expr) {
		x, v, ok := set(p.stmt())
		if !ok || c.local(x) == nil {
			return "", "", nil
		}
		v = uncast(v)
		if v.Op != csrc.Binary || mirrored[v.Text] != "" || v.Text == "&&" || v.Text == "||" || v.Text == "," || v.Assigns() {
			return "", "", nil
		}
		y := uncast(v.Kids[0])
		if y.Op != csrc.Name || y.Text == x || c.local(y.Text) == nil && c.param(y.Text) == nil || c.typeOf(y) != c.typeOf(csrc.N(x)) || uses(v.Kids[1], x) {
			return "", "", nil
		}
		return x, y.Text, v
	}
	p, ok := c.pick(c.places(), func(p place) bool { x, _, _ := of(p); return x != "" })
	if !ok {
		return false
	}
	x, y, v := of(p)
	p.stmt().E = csrc.Bin(v.Text+"=", csrc.N(y), v.Kids[1])
	c.rename(x, y)
	return true
}

// beforeCondition names a value that an arm of an if reads first, and reads it in front of the if.
func beforeCondition(c *change) bool {
	s, ok := c.pickSlot(func(s slot) bool {
		e := *s.at
		return !s.stored && (e.Op == csrc.Arrow || e.Op == csrc.Name && strings.HasPrefix(e.Text, "g_") || e.Op == csrc.Unary && e.Text == "*") &&
			s.in.stmt().Kind != csrc.Decl && c.around(s.in) != nil
	})
	if !ok {
		return false
	}
	e, n := *s.at, c.fresh()
	ty := c.typeOf(e)
	if ty == "void" || strings.Contains(ty, "(") {
		return false
	}
	*s.at = csrc.N(n)
	at := *c.around(s.in)
	back := 0
	if at.at > 0 && (*at.list)[at.at-1].Kind == csrc.Simple && c.one(2) { // in front of what the test is made of
		back = 1
	}
	at.insert(-back, assign(n, e.Clone()))
	c.declare(ty, n)
	return true
}

// around is the if whose arm holds p.
func (c *change) around(p place) *place {
	for _, q := range c.places() {
		if s := q.stmt(); s.Kind == csrc.If && (&s.Body == p.list || &s.Else == p.list) {
			return &q
		}
	}
	return nil
}

// oneStructure: two globals that lie close together are members of one structure, reached through a pointer. The
// compiler then keeps a store to the one in front of a store to the other.
func oneStructure(c *change) bool {
	address := func(n string) (int64, bool) {
		if !strings.HasPrefix(n, "g_") {
			return 0, false
		}
		a, err := strconv.ParseInt(n[2:], 16, 64)
		return a, err == nil
	}
	type global struct {
		it *csrc.Item
		at int64
	}
	var all []global
	for _, it := range c.f.Items {
		if a, ok := address(it.V.Name); it.Kind == csrc.Global && ok && c.mentions(it.V.Name) > 0 {
			all = append(all, global{it, a})
		}
	}
	type two struct{ a, b global }
	var pairs []two
	for _, a := range all {
		for _, b := range all {
			if b.at-a.at == 4 && a.it.V.Suffix == "" && !strings.HasPrefix(a.it.V.Type, "unsigned char") && a.it.V.Type != "char" && !strings.HasSuffix(a.it.V.Type, "short") {
				pairs = append(pairs, two{a, b})
			}
		}
	}
	if len(pairs) == 0 {
		return false
	}
	p := pairs[c.r.Intn(len(pairs))]
	tag, v := "G"+strconv.FormatInt(p.a.at, 16), c.fresh()
	for _, it := range c.f.Items {
		if it.Kind == csrc.Struct && strings.Contains(it.Head, tag) {
			return false
		}
	}
	second := csrc.Var{Type: p.b.it.V.Type, Name: "f4", Suffix: p.b.it.V.Suffix}
	if second.Suffix == "[]" {
		second.Suffix = "[1]"
	}
	at := 0
	for i, it := range c.f.Items {
		if it == p.a.it || it == p.b.it {
			at = i + 1
		}
	}
	item := &csrc.Item{Kind: csrc.Struct, Head: "struct " + tag, Members: []csrc.Var{{Type: p.a.it.V.Type, Name: "f0"}, second}}
	c.f.Items = append(c.f.Items[:at:at], append([]*csrc.Item{item}, c.f.Items[at:]...)...)
	member := map[string]string{p.a.it.V.Name: "f0", p.b.it.V.Name: "f4"}
	for _, s := range c.allSlots() {
		if e := *s.at; e.Op == csrc.Name && member[e.Text] != "" {
			*s.at = &csrc.Expr{Op: csrc.Arrow, Text: member[e.Text], Kids: []*csrc.Expr{csrc.N(v)}}
		}
	}
	body := c.f.Func.Body
	n := 0
	for n < len(body) && body[n].Kind == csrc.Decl && body[n].E == nil {
		n++
	}
	start := assign(v, &csrc.Expr{Op: csrc.Cast, Text: tag + " *", Kids: []*csrc.Expr{csrc.Un("&", csrc.N(p.a.it.V.Name))}})
	c.f.Func.Body = slices.Insert(body, n, start)
	c.declare(tag+" *", v)
	return true
}
