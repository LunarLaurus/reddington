package permute

import (
	"slices"

	"reddington/internal/csrc"
)

// What a decompiler writes differs from what was compiled in ways random rewrites reach slowly or never. Each pass here
// undoes one everywhere at once; Search tries them before it guesses. A pattern found in one function's draft belongs
// here, so that every open function gets it.
var seedPasses = []func(*change) bool{splitEveryOr, everySwitch, everyByteTest, everyFall, everyOtherKeeper, everyChoiceOut, everyHalving}

// equalsConstant reads "if (v == n)", one link of a chain on one value.
func equalsConstant(s *csrc.Stmt) (value, constant *csrc.Expr, ok bool) {
	if s.Kind != csrc.If || s.E.Op != csrc.Binary || s.E.Text != "==" || s.E.Kids[1].Op != csrc.Number {
		return nil, nil, false
	}
	return s.E.Kids[0], s.E.Kids[1], true
}

// breakInside says the statements hold a break that would bind to a switch put around them.
func breakInside(list []*csrc.Stmt) bool {
	for _, s := range list {
		switch s.Kind {
		case csrc.Break:
			return true
		case csrc.While, csrc.DoWhile, csrc.For, csrc.Switch:
			continue
		}
		if breakInside(s.Body) || breakInside(s.Else) {
			return true
		}
	}
	return false
}

// switchOf makes "if (v == a) ... else if (v == b) ..." a switch on v.
func switchOf(s *csrc.Stmt) (*csrc.Stmt, bool) {
	on, _, ok := equalsConstant(s)
	if !ok {
		return nil, false
	}
	var body []*csrc.Stmt
	arms := 0
	for at := s; ; {
		v, n, ok := equalsConstant(at)
		if !ok || !v.Equal(on) || breakInside(at.Body) {
			return nil, false
		}
		body = append(append(body, &csrc.Stmt{Kind: csrc.Case, E: n}), at.Body...)
		if !leaves(last(at.Body)) {
			body = append(body, &csrc.Stmt{Kind: csrc.Break})
		}
		arms++
		if len(at.Else) == 0 {
			break
		}
		if len(at.Else) == 1 {
			if v, _, ok := equalsConstant(at.Else[0]); ok && v.Equal(on) {
				at = at.Else[0]
				continue
			}
		}
		if breakInside(at.Else) {
			return nil, false
		}
		body = append(append(body, &csrc.Stmt{Kind: csrc.Case}), at.Else...)
		if !leaves(last(at.Else)) {
			body = append(body, &csrc.Stmt{Kind: csrc.Break})
		}
		break
	}
	if arms < 2 {
		return nil, false
	}
	return &csrc.Stmt{Kind: csrc.Switch, E: on, Body: body}, true
}

// everySwitch makes each chain of tests of one value a switch, and reads the value where the switch is when a local only
// carried it there.
func everySwitch(c *change) bool {
	made := false
	for range 64 {
		// The first in the text is the head of its chain: a later link alone would leave the head outside the switch.
		ps := c.places()
		i := slices.IndexFunc(ps, func(p place) bool { _, ok := switchOf(p.stmt()); return ok })
		if i < 0 {
			break
		}
		p := ps[i]
		sw, _ := switchOf(p.stmt())
		p.replace(1, sw)
		made = true
		if p.at == 0 || sw.E.Op != csrc.Name || c.local(sw.E.Text) == nil {
			continue
		}
		before := place{p.list, p.at - 1}
		name, value, carries := set(before.stmt())
		if s := before.stmt(); s.Kind == csrc.Decl && s.E != nil {
			name, value, carries = s.Label, s.E, true
		}
		if carries && name == sw.E.Text && !c.readElsewhere(name, p) {
			sw.E = value
			before.replace(1)
		}
	}
	return made
}

// everyByteTest writes "(char)x != 0" as the mask it is.
func everyByteTest(c *change) bool {
	made := false
	for _, s := range c.allSlots() {
		e := *s.at
		if e.Op != csrc.Binary || e.Text != "==" && e.Text != "!=" {
			continue
		}
		cast, zero := e.Kids[0], e.Kids[1]
		if cast.Op != csrc.Cast || cast.Text != "char" && cast.Text != "unsigned char" ||
			zero.Op != csrc.Number || zero.Text != "0" && zero.Text != `'\0'` {
			continue
		}
		*s.at = csrc.Bin(e.Text, csrc.Bin("&", cast.Kids[0], csrc.Num("0xff")), csrc.Num("0"))
		made = true
	}
	return made
}

// everyFall writes out, at the end of a case that falls into the next one, what it falls into. A compiler merges the equal
// ends of two cases, and a decompiler reads the merged code back as one case falling into the other.
func everyFall(c *change) bool {
	made := false
	for _, p := range c.places() {
		sw := p.stmt()
		if sw.Kind != csrc.Switch {
			continue
		}
		// From the last label back, so that a case takes what the ones below it already hold.
		for i := len(sw.Body) - 1; i > 0; i-- {
			if sw.Body[i].Kind != csrc.Case || sw.Body[i-1].Kind == csrc.Case || leaves(sw.Body[i-1]) {
				continue
			}
			tail, ok := tailFrom(sw.Body[i:])
			if !ok {
				continue
			}
			sw.Body = slices.Insert(sw.Body, i, tail...)
			made = true
		}
	}
	return made
}

// tailFrom copies what runs from a label on up to the statement that leaves. Labels of cases are passed over; a label of a
// goto cannot be written twice.
func tailFrom(l []*csrc.Stmt) ([]*csrc.Stmt, bool) {
	var out []*csrc.Stmt
	for _, s := range l {
		if s.Kind == csrc.Case {
			continue
		}
		if labelInside(s) {
			return nil, false
		}
		out = append(out, s.Clone())
		if leaves(s) {
			return out, true
		}
	}
	return append(out, &csrc.Stmt{Kind: csrc.Break}), true
}

func labelInside(s *csrc.Stmt) bool {
	return s.Kind == csrc.Label || slices.ContainsFunc(s.Body, labelInside) || slices.ContainsFunc(s.Else, labelInside)
}

// everyOtherKeeper rewrites "if (b <= a) a = b;" as "if (a < b) b = a;" with b read from there on. Either local can keep
// the smaller, or the larger, of the two, and which one does decides the registers. It is left alone inside a loop, and
// when b is named again further on.
func everyOtherKeeper(c *change) bool {
	strict := map[string]string{"<": "<", "<=": "<", ">": ">", ">=": ">"}
	made := false
	for i, s := range c.f.Func.Body {
		if s.Kind != csrc.If || len(s.Else) > 0 || len(s.Body) != 1 || s.E.Op != csrc.Binary || strict[s.E.Text] == "" {
			continue
		}
		to, value, ok := set(s.Body[0])
		if !ok || value.Op != csrc.Name {
			continue
		}
		from := value.Text
		l, r := s.E.Kids[0], s.E.Kids[1]
		if from == to || l.Op != csrc.Name || r.Op != csrc.Name || l.Text != from || r.Text != to ||
			c.declaredAs(from) == "" || c.declaredAs(from) != c.declaredAs(to) || c.namedIn(c.f.Func.Body[i+1:], from) {
			continue
		}
		s.E = csrc.Bin(strict[s.E.Text], csrc.N(to), csrc.N(from))
		s.Body[0] = assign(from, csrc.N(to))
		rest := change{f: &csrc.File{Func: &csrc.Func{Body: c.f.Func.Body[i+1:]}}}
		rest.rename(to, from)
		made = true
	}
	return made
}

// declaredAs is the type a parameter or local is declared with, or "" for any other name.
func (c *change) declaredAs(name string) string {
	if p := c.param(name); p != nil {
		return p.Type
	}
	if d := c.local(name); d != nil && d.Suffix == "" {
		return d.Type
	}
	return ""
}

// namedIn reports whether the statements name name.
func (c *change) namedIn(l []*csrc.Stmt, name string) bool {
	in := change{f: &csrc.File{Func: &csrc.Func{Body: l}}}
	return slices.ContainsFunc(in.allSlots(), func(s slot) bool { return uses(*s.at, name) })
}

// everyChoiceOut writes a statement that holds one "c ? a : b" as an if with a copy of the statement in each arm. A
// statement that does anything else on the way, such as a second call, is left alone: c would move in front of it.
func everyChoiceOut(c *change) bool {
	made := false
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.Simple && s.Kind != csrc.Return || s.E == nil {
			continue
		}
		var choices []*csrc.Expr
		effects := 0
		var walk func(e *csrc.Expr)
		walk = func(e *csrc.Expr) {
			switch {
			case e.Op == csrc.Cond:
				choices = append(choices, e)
				return
			case e != s.E && (e.Op == csrc.Call || e.Assigns() || e.Op == csrc.Post ||
				e.Op == csrc.Unary && (e.Text == "++" || e.Text == "--")):
				effects++
			}
			for _, k := range e.Kids {
				walk(k)
			}
		}
		walk(s.E)
		if len(choices) != 1 || effects > 0 {
			continue
		}
		arm := func(i int) []*csrc.Stmt {
			n := s.Clone()
			n.E = replaced(n.E, choices[0], choices[0].Kids[i])
			return []*csrc.Stmt{n}
		}
		p.replace(1, &csrc.Stmt{Kind: csrc.If, E: choices[0].Kids[0], Body: arm(1), Else: arm(2)})
		made = true
	}
	return made
}

// replaced is a copy of e with every expression spelled like old spelled like now.
func replaced(e, old, now *csrc.Expr) *csrc.Expr {
	if e.Equal(old) {
		return now.Clone()
	}
	n := &csrc.Expr{Op: e.Op, Text: e.Text}
	for _, k := range e.Kids {
		n.Kids = append(n.Kids, replaced(k, old, now))
	}
	return n
}

// everyHalving does in place what every read of a parameter does to it: where a parameter is only ever read as
// "p >> n" or "p / n", with the one n, the function starts with "p >>= n" and reads p. A decompiler puts the
// result where it is used and leaves no trace of the assignment.
func everyHalving(c *change) bool {
	body := c.f.Func.Body
	decls := 0
	for decls < len(body) && body[decls].Kind == csrc.Decl {
		decls++
	}
	made := false
	for _, v := range c.f.Func.Params {
		var at []slot
		var first *csrc.Expr
		for _, s := range c.allSlots() {
			e := *s.at
			if e.Op != csrc.Binary || e.Text != ">>" && e.Text != "/" || e.Kids[1].Op != csrc.Number ||
				e.Kids[0].Op != csrc.Name || e.Kids[0].Text != v.Name || first != nil && !e.Equal(first) {
				continue
			}
			if s.in.stmt().Kind == csrc.Decl {
				return made
			}
			first, at = e, append(at, s)
		}
		if first == nil || len(at) != c.mentions(v.Name) {
			continue
		}
		step := csrc.Bin(first.Text+"=", csrc.N(v.Name), first.Kids[1])
		for _, s := range at {
			*s.at = csrc.N(v.Name)
		}
		c.f.Func.Body = slices.Insert(c.f.Func.Body, decls, &csrc.Stmt{Kind: csrc.Simple, E: step})
		made = true
	}
	return made
}
