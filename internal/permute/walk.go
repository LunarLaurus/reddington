package permute

import (
	"slices"
	"strconv"

	"reddington/internal/csrc"
)

// walkList puts back "q = p; while (q->next) { q = q->next; } tail(q);". The compiler makes the first test on p itself,
// and where there is no second round it has the tail twice: once for p and once for q.
func walkList(c *change) bool {
	type walk struct {
		p, q string
		next *csrc.Expr // of q
		tail []*csrc.Stmt
		n    int // how many statements the walk takes the place of
	}
	read := func(at place) (walk, bool) {
		l, i := *at.list, at.at
		// "t = next(p);" may stand in front of the test, inside it, or be left out
		first := func(e *csrc.Expr, before *csrc.Stmt) (v *csrc.Expr, t string, taken bool) {
			e = uncast(e)
			if e.Op == csrc.Binary && e.Text == "!=" && isZero(e.Kids[1]) {
				e = uncast(e.Kids[0])
			}
			if e.Op == csrc.Binary && e.Text == "=" && e.Kids[0].Op == csrc.Name {
				return uncast(e.Kids[1]), e.Kids[0].Text, false
			}
			if x, v, ok := set(before); ok && (e.Op == csrc.Name && e.Text == x || uncast(v).Equal(e)) {
				return uncast(v), x, true
			}
			return e, "", false
		}
		s := l[i]
		if s.Kind != csrc.If || s.E == nil || i == 0 {
			return walk{}, false
		}
		v, t, taken := first(s.E, l[i-1])
		if !taken || t == "" {
			return walk{}, false
		}
		var w walk
		for _, pv := range c.f.Func.Params {
			if uses(v, pv.Name) {
				w.p = pv.Name
			}
		}
		if w.p == "" || len(s.Body) < 2 {
			return walk{}, false
		}
		// the body: do { t = next(q = t); } while (t); tail(q)
		d := s.Body[0]
		if d.Kind != csrc.DoWhile || len(d.Body) == 0 || len(d.Body) > 2 || asTest(d.E) != asTest(csrc.N(t)) {
			return walk{}, false
		}
		x, nv, ok := set(last(d.Body))
		if !ok || x != t {
			return walk{}, false
		}
		nv = nv.Clone()
		if len(d.Body) == 2 {
			q, from, ok := set(d.Body[0])
			if !ok || uncast(from).Op != csrc.Name || uncast(from).Text != t {
				return walk{}, false
			}
			w.q = q
		} else {
			var in *csrc.Expr
			for _, k := range find2(nv, "=") {
				if f := uncast(k.Kids[1]); k.Kids[0].Op == csrc.Name && f.Op == csrc.Name && f.Text == t {
					in = k
				}
			}
			if in == nil {
				return walk{}, false
			}
			w.q = in.Kids[0].Text
			*in = *csrc.N(w.q)
		}
		if w.q == t || c.local(w.q) == nil {
			return walk{}, false
		}
		w.next = with(nv, t, csrc.N(w.q))
		tail := s.Body[1:]
		other := l[i+1:]
		if len(s.Else) > 0 {
			other = s.Else
		}
		drop := func(l []*csrc.Stmt) []*csrc.Stmt {
			if e := last(l); e != nil && e.Kind == csrc.Return && e.E == nil {
				return l[:len(l)-1]
			}
			return l
		}
		a, b := drop(tail), drop(other)
		if len(a) != len(b) || len(a) == 0 {
			return walk{}, false
		}
		// the same tail, for q where the other one has p
		for k := range a {
			if a[k].Kind != csrc.Simple || b[k].Kind != csrc.Simple || bareText(with(a[k].E, w.q, csrc.N(w.p))) != bareText(b[k].E) {
				return walk{}, false
			}
		}
		w.tail, w.n = tail, len(l)-i
		if len(s.Else) > 0 {
			w.n = 1
		}
		return w, true
	}
	p, ok := c.pick(c.places(), func(p place) bool { _, ok := read(p); return ok })
	if !ok {
		return false
	}
	w, _ := read(p)
	from := csrc.N(w.p)
	if ty := c.typeOf(csrc.N(w.q)); ty != c.typeOf(from) {
		from = &csrc.Expr{Op: csrc.Cast, Text: ty, Kids: []*csrc.Expr{from}}
	}
	step := csrc.Bin("=", csrc.N(w.q), w.next.Clone())
	if ty := c.typeOf(csrc.N(w.q)); ty != c.typeOf(w.next) {
		step.Kids[1] = &csrc.Expr{Op: csrc.Cast, Text: ty, Kids: []*csrc.Expr{step.Kids[1]}}
	}
	loop := &csrc.Stmt{Kind: csrc.While, E: w.next, Body: []*csrc.Stmt{{Kind: csrc.Simple, E: step}}}
	out := append([]*csrc.Stmt{assign(w.q, from), loop}, w.tail...)
	place{p.list, p.at - 1}.replace(w.n+1, out...)
	return true
}

func isZero(e *csrc.Expr) bool {
	e = uncast(e)
	n, err := strconv.ParseInt(e.Text, 0, 64)
	return e.Op == csrc.Number && err == nil && n == 0
}

// find2 lists the binary expressions with an operator.
func find2(e *csrc.Expr, op string) []*csrc.Expr {
	if e == nil {
		return nil
	}
	var out []*csrc.Expr
	if e.Op == csrc.Binary && e.Text == op {
		out = append(out, e)
	}
	for _, k := range e.Kids {
		out = append(out, find2(k, op)...)
	}
	return out
}

// bareText is an expression's text without its casts.
func bareText(e *csrc.Expr) string {
	var bare func(e *csrc.Expr) *csrc.Expr
	bare = func(e *csrc.Expr) *csrc.Expr {
		e = uncast(e)
		n := &csrc.Expr{Op: e.Op, Text: e.Text}
		for _, k := range e.Kids {
			n.Kids = append(n.Kids, bare(k))
		}
		return n
	}
	return bare(e).String()
}

// fillLoop: "memset(p, 0, n * 4);" was a loop, which the compiler makes the same instructions of but in another order.
func fillLoop(c *change) bool {
	filled := func(p place) (to, n *csrc.Expr) {
		s := p.stmt()
		if s.Kind != csrc.Simple || s.E.Op != csrc.Call || s.E.Kids[0].Op != csrc.Name || s.E.Kids[0].Text != "memset" || len(s.E.Kids) != 4 || !isZero(s.E.Kids[2]) {
			return nil, nil
		}
		size := uncast(s.E.Kids[3])
		if size.Op == csrc.Binary && size.Text == "*" && uncast(size.Kids[1]).Text == "4" {
			return s.E.Kids[1], size.Kids[0]
		}
		if k, err := strconv.ParseInt(size.Text, 0, 32); size.Op == csrc.Number && err == nil && k%4 == 0 && k > 0 {
			return s.E.Kids[1], csrc.Num(strconv.FormatInt(k/4, 10))
		}
		return nil, nil
	}
	p, ok := c.pick(c.places(), func(p place) bool { to, _ := filled(p); return to != nil })
	if !ok {
		return false
	}
	to, n := filled(p)
	at := p
	if o := c.around(p); o != nil && len(o.stmt().Body) == 1 && len(o.stmt().Else) == 0 && asTest(o.stmt().E) == asTest(n) { // the loop tests that
		at = *o
	}
	q := c.fresh()
	c.declare("int *", q)
	at.list, at.at = c.again(at)
	i := c.fresh()
	ty := []string{"int", "unsigned int"}[c.r.Intn(2)]
	c.declare(ty, i)
	at.list, at.at = c.again(at)
	start := assign(q, &csrc.Expr{Op: csrc.Cast, Text: "int *", Kids: []*csrc.Expr{uncast(to).Clone()}})
	zero := func(e *csrc.Expr) []*csrc.Stmt {
		return []*csrc.Stmt{{Kind: csrc.Simple, E: csrc.Bin("=", e, csrc.Num("0"))}}
	}
	var out []*csrc.Stmt
	if c.one(2) {
		out = []*csrc.Stmt{start, {Kind: csrc.For, Init: csrc.Bin("=", csrc.N(i), csrc.Num("0")), E: csrc.Bin("<", csrc.N(i), n.Clone()),
			Step: &csrc.Expr{Op: csrc.Post, Text: "++", Kids: []*csrc.Expr{csrc.N(i)}},
			Body: zero(&csrc.Expr{Op: csrc.Index, Kids: []*csrc.Expr{csrc.N(q), csrc.N(i)}})}}
	} else {
		out = []*csrc.Stmt{start, assign(i, n.Clone()), {Kind: csrc.While, E: &csrc.Expr{Op: csrc.Post, Text: "--", Kids: []*csrc.Expr{csrc.N(i)}},
			Body: zero(csrc.Un("*", &csrc.Expr{Op: csrc.Post, Text: "++", Kids: []*csrc.Expr{csrc.N(q)}}))}}
	}
	if at.at > 0 && c.one(2) { // the pointer is read before the count is made
		if (*at.list)[at.at-1].Kind == csrc.Simple {
			at.insert(-1, out[0])
			at.at++
			out = out[1:]
		}
	}
	at.replace(1, out...)
	return true
}

// again finds a place after the declarations in front have grown.
func (c *change) again(p place) (*[]*csrc.Stmt, int) {
	if p.list == &c.f.Func.Body {
		return p.list, p.at + 1
	}
	return p.list, p.at
}

// stepWalk: "if (p->f0) for (;;) { if (!p->f1) break; p = p + 1; }" is "while (p->f0) p = p + 1;". The compiler reads
// what the step comes to before it makes the step.
func stepWalk(c *change) bool {
	type walk struct {
		test *csrc.Expr // it goes on while this holds
		step *csrc.Stmt
		in   bool // the first test is an if around the loop, not one in front of it
	}
	read := func(p place) (walk, bool) {
		s := p.stmt()
		if !endless(s) || len(s.Body) != 2 || s.Body[0].Kind != csrc.If || len(s.Body[0].Else) > 0 {
			return walk{}, false
		}
		x, v, ok := set(s.Body[1])
		if !ok {
			return walk{}, false
		}
		n := c.stepBy(x, v)
		leave := s.Body[0].Body
		if n == 0 || len(leave) != 1 {
			return walk{}, false
		}
		stop := c.shifted(s.Body[0].E, x, n)
		if stop == nil {
			return walk{}, false
		}
		go1 := not(stop.Clone())
		if q := c.around(p); q != nil && p.at == 0 && len(*p.list) == 1 && asTest(q.stmt().E) == asTest(go1) && leave[0].Kind != csrc.Return {
			return walk{go1, s.Body[1], true}, true
		}
		if p.at > 0 {
			f := (*p.list)[p.at-1]
			if f.Kind == csrc.If && len(f.Else) == 0 && asTest(f.E) == asTest(stop) && csrc.StmtText(f.Body) == csrc.StmtText(leave) {
				return walk{go1, s.Body[1], false}, true
			}
		}
		return walk{}, false
	}
	p, ok := c.pick(c.places(), func(p place) bool { _, ok := read(p); return ok })
	if !ok {
		return false
	}
	w, _ := read(p)
	loop := &csrc.Stmt{Kind: csrc.While, E: w.test, Body: []*csrc.Stmt{w.step}}
	leave := p.stmt().Body[0].Body
	if w.in {
		c.around(p).replace(1, loop)
		return true
	}
	out := []*csrc.Stmt{loop}
	if leave[0].Kind != csrc.Break {
		out = append(out, leave...)
	}
	place{p.list, p.at - 1}.replace(2, out...)
	return true
}

// stepBy is by how many bytes "x = v" moves the pointer x on, or 0.
func (c *change) stepBy(x string, v *csrc.Expr) int64 {
	v = uncast(v)
	if v.Op != csrc.Binary || v.Text != "+" {
		return 0
	}
	n, ok := numeral(v.Kids[1])
	if y := uncast(v.Kids[0]); !ok || y.Op != csrc.Name || y.Text != x || v.Kids[0].Op != csrc.Cast { // a pointer counted in its own size says nothing about bytes
		return 0
	}
	return n
}

// shifted is e for x moved on by n bytes, or nil when a member has no fellow n bytes in front of it.
func (c *change) shifted(e *csrc.Expr, x string, n int64) *csrc.Expr {
	out, moved, ok := e.Clone(), 0, true
	var walk func(e *csrc.Expr)
	walk = func(e *csrc.Expr) {
		if e.Op == csrc.Arrow && e.Kids[0].Op == csrc.Name && e.Kids[0].Text == x && len(e.Text) > 1 {
			ty := c.typeOf(csrc.N(x))
			at, err := strconv.ParseInt(e.Text[1:], 16, 32)
			name := "f" + strconv.FormatInt(at-n, 16)
			a, b := c.f.Member(ty, e.Text), c.f.Member(ty, name)
			if err != nil || a == nil || b == nil || a.Type != b.Type {
				ok = false
				return
			}
			e.Text = name
			moved++
			return
		}
		if e.Op == csrc.Name && e.Text == x {
			ok = false
		}
		for _, k := range e.Kids {
			walk(k)
		}
	}
	walk(out)
	if !ok || moved == 0 {
		return nil
	}
	return out
}

// moveCase takes one case of a switch, with its statements, to another place in it. Visual C++ numbers the entries of a
// jump table in the order in which the source has the cases.
func moveCase(c *change) bool {
	type group struct{ from, to int }
	groups := func(s *csrc.Stmt) []group {
		if s.Kind != csrc.Switch {
			return nil
		}
		var out []group
		for i := 0; i < len(s.Body); {
			if s.Body[i].Kind != csrc.Case {
				return nil
			}
			g := group{from: i}
			for i < len(s.Body) && s.Body[i].Kind == csrc.Case {
				i++
			}
			for i < len(s.Body) && s.Body[i].Kind != csrc.Case {
				i++
			}
			g.to = i
			if l := s.Body[i-1]; !leavesCase(l) {
				if i < len(s.Body) { // it runs on into the next one
					return nil
				}
			}
			out = append(out, g)
		}
		return out
	}
	p, ok := c.pick(c.places(), func(p place) bool { return len(groups(p.stmt())) > 1 })
	if !ok {
		return false
	}
	s := p.stmt()
	gs := groups(s)
	i, j := c.r.Intn(len(gs)), c.r.Intn(len(gs))
	if i == j {
		return false
	}
	var parts [][]*csrc.Stmt
	for _, g := range gs {
		part := append([]*csrc.Stmt(nil), s.Body[g.from:g.to]...)
		if !leavesCase(part[len(part)-1]) { // the last one has another behind it now
			part = append(part, &csrc.Stmt{Kind: csrc.Break})
		}
		parts = append(parts, part)
	}
	moved := parts[i]
	parts = slices.Delete(parts, i, i+1)
	parts = slices.Insert(parts, j, moved)
	s.Body = slices.Concat(parts...)
	return true
}

func leavesCase(s *csrc.Stmt) bool {
	return s.Kind == csrc.Break || s.Kind == csrc.Return || s.Kind == csrc.Goto || s.Kind == csrc.Continue
}
