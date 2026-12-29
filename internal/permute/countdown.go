package permute

import (
	"strings"

	"reddington/internal/csrc"
)

// countDown: a loop that only counts to n becomes one that counts n down to nothing, the shape a decompiler shows for
// it. "for (v = 0; v < n; v++) body" is "v = n; if (v > 0) do body while (--v);" when nothing else reads v and the body
// leaves n alone.
func countDown(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool { return c.counts(p.stmt()) })
	if !ok {
		return false
	}
	s := p.stmt()
	name, n := s.Init.Kids[0].Text, s.E.Kids[1]
	var start *csrc.Stmt
	if s.Type != "" {
		start = &csrc.Stmt{Kind: csrc.Decl, Type: s.Type, Label: name, E: n}
	} else {
		start = assign(name, n)
	}
	more := csrc.Bin(">", csrc.N(name), csrc.Num("0"))
	if c.one(3) {
		p.replace(1, start, &csrc.Stmt{Kind: csrc.For, E: more, Step: csrc.Un("--", csrc.N(name)), Body: s.Body})
		return true
	}
	p.replace(1, start, &csrc.Stmt{Kind: csrc.If, E: more, Body: []*csrc.Stmt{
		{Kind: csrc.DoWhile, E: csrc.Un("--", csrc.N(name)), Body: s.Body}}})
	return true
}

// counts reports whether s is a loop from 0 below a bound by ones whose counter nothing else reads.
func (c *change) counts(s *csrc.Stmt) bool {
	if s.Kind != csrc.For || s.Init == nil || s.E == nil || s.Step == nil {
		return false
	}
	i, e := s.Init, s.E
	if i.Op != csrc.Binary || i.Text != "=" || i.Kids[0].Op != csrc.Name || i.Kids[1].Op != csrc.Number || i.Kids[1].Text != "0" {
		return false
	}
	name := i.Kids[0].Text
	if e.Op != csrc.Binary || e.Text != "<" || e.Kids[0].Op != csrc.Name || e.Kids[0].Text != name || uses(e.Kids[1], name) {
		return false
	}
	if step := strings.NewReplacer(" ", "", "(", "", ")", "").Replace(s.Step.String()); step != name+"++" && step != "++"+name {
		return false
	}
	// The bound is names and numbers only, so that taking it once reads the same value as taking it at every turn.
	var bound []string
	var plain func(x *csrc.Expr) bool
	plain = func(x *csrc.Expr) bool {
		switch x.Op {
		case csrc.Name:
			bound = append(bound, x.Text)
		case csrc.Number:
		case csrc.Binary:
			if x.Text != "+" && x.Text != "-" && x.Text != "*" && x.Text != "/" {
				return false
			}
		default:
			return false
		}
		for _, k := range x.Kids {
			if !plain(k) {
				return false
			}
		}
		return true
	}
	if !plain(e.Kids[1]) {
		return false
	}
	for _, p := range c.places() {
		t := p.stmt()
		if t == s {
			continue
		}
		for _, x := range []*csrc.Expr{t.E, t.Init, t.Step} {
			if uses(x, name) {
				return false
			}
		}
	}
	var writes func(x *csrc.Expr) bool
	writes = func(x *csrc.Expr) bool {
		if x == nil {
			return false
		}
		text := x.String()
		for _, b := range bound {
			changed := x.Op == csrc.Binary && strings.HasSuffix(x.Text, "=") && x.Text != "==" && x.Text != "!=" &&
				x.Text != "<=" && x.Text != ">=" && x.Kids[0].Op == csrc.Name && x.Kids[0].Text == b
			if changed || (x.Op != csrc.Binary && len(x.Kids) == 1 && uses(x.Kids[0], b) &&
				(strings.Contains(text, "++") || strings.Contains(text, "--") || strings.HasPrefix(text, "&"))) {
				return true
			}
		}
		for _, k := range x.Kids {
			if writes(k) {
				return true
			}
		}
		return false
	}
	var clean func(list []*csrc.Stmt) bool
	clean = func(list []*csrc.Stmt) bool {
		for _, t := range list {
			if writes(t.E) || writes(t.Init) || writes(t.Step) || !clean(t.Body) || !clean(t.Else) {
				return false
			}
		}
		return true
	}
	return clean(s.Body)
}
