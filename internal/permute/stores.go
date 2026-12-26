package permute

import "reddington/internal/csrc"

// joinStores joins two ways that store a different value in one place and otherwise end alike: "if (p) { s; x = p; t; return; }
// t; x = 0;" is "if (p) { s; } else { p = 0; } x = p; t;". Visual C++ makes the two endings of the one: a value that is a
// constant on one way is worth a copy of what follows. least is how many statements have to be alike besides the store.
func joinStores(c *change, p place, least int) bool {
	s, l := p.stmt(), *p.list
	if s.Kind != csrc.If || len(s.Body) == 0 {
		return false
	}
	a, b, n := s.Body, s.Else, 1
	var out *csrc.Stmt
	if len(s.Else) == 0 { // the first way leaves, and the second is the rest
		out = last(a)
		if out.Kind != csrc.Return {
			return false
		}
		a, b, n = a[:len(a)-1], l[p.at+1:], len(l)-p.at
		switch {
		case len(b) > 0 && last(b).Kind == csrc.Return && sameStmt(last(b), out):
			b = b[:len(b)-1]
		case p.list != &c.f.Func.Body || out.E != nil:
			return false
		}
	}
	return joinEnds(c, p, n, s.E, a, b, out, least) || joinEnds(c, p, n, not(s.E), b, a, out, least)
}

// joinEnds does it for the n statements at p, which run a when e holds and b otherwise, and then out unless that is nil. b is the
// way with the constant.
func joinEnds(c *change, p place, n int, e *csrc.Expr, a, b []*csrc.Stmt, out *csrc.Stmt, least int) bool {
	s := p.stmt()
	if len(b) == 0 || len(a) < len(b) {
		return false
	}
	store := func(t *csrc.Stmt) (at, v *csrc.Expr) {
		if t.Kind != csrc.Simple || t.E.Op != csrc.Binary || t.E.Text != "=" || !pure(t.E.Kids[0]) {
			return nil, nil
		}
		return t.E.Kids[0], t.E.Kids[1]
	}
	// The endings have the same statements, in any order, but for the value of one store.
	left := append([]*csrc.Stmt(nil), a[len(a)-len(b):]...)
	var tail []*csrc.Stmt
	var odd *csrc.Stmt
	for _, t := range b {
		if t.Kind != csrc.Simple {
			return false
		}
		found := false
		for i, u := range left {
			if u != nil && sameStmt(t, u) {
				left[i], found = nil, true
				break
			}
		}
		if !found {
			if odd != nil {
				return false
			}
			odd = t
		}
	}
	if odd == nil || len(b)-1 < least {
		return false
	}
	to, zero := store(odd)
	if to == nil || to.Op == csrc.Name && c.local(to.Text) != nil || uncast(zero).Op != csrc.Number {
		return false
	}
	var value *csrc.Expr
	for i, u := range a[len(a)-len(b):] {
		if left[i] == nil {
			tail = append(tail, u)
			continue
		}
		at, v := store(u)
		if at == nil || !at.Equal(to) || uncast(v).Op == csrc.Number {
			return false
		}
		value = v
		tail = append(tail, u)
	}
	name := uncast(value)
	body := a[:len(a)-len(b)]
	other := []*csrc.Stmt(nil)
	if name.Op == csrc.Name && (c.local(name.Text) != nil || c.param(name.Text) != nil) {
		for _, t := range tail { // nothing but the store may still want the old value
			if at, v := store(t); (at == nil || !at.Equal(to) || v != value) && uses(t.E, name.Text) {
				return false
			}
		}
		if out != nil && out.E != nil && uses(out.E, name.Text) {
			return false
		}
		other = []*csrc.Stmt{assign(name.Text, zero)}
	} else {
		ty := c.typeOf(to)
		if ty == "" || ty == "void" {
			return false
		}
		n := c.fresh()
		body = append(body[:len(body):len(body)], assign(n, value))
		other = []*csrc.Stmt{assign(n, zero)}
		for i, t := range tail {
			if at, v := store(t); at != nil && v == value {
				tail[i] = &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("=", at, csrc.N(n))}
			}
		}
		c.declare(ty, n)
		if p.list == &c.f.Func.Body { // the declaration stands in front now
			for i, t := range *p.list {
				if t == s {
					p.at = i
				}
			}
		}
	}
	join := &csrc.Stmt{Kind: csrc.If, E: e, Body: body, Else: other}
	if len(body) == 0 {
		join.E, join.Body, join.Else = not(e), other, nil
	}
	with := append([]*csrc.Stmt{join}, tail...)
	if out != nil && out.E != nil {
		with = append(with, out)
	}
	p.replace(n, with...)
	return true
}

func storeHabit(c *change) bool {
	for _, p := range c.places() {
		if joinStores(c, p, 1) {
			return true
		}
	}
	return false
}

// joinStore is the same as a rewrite, also where nothing but the store is alike.
func joinStore(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.If })
	return ok && joinStores(c, p, 0)
}
