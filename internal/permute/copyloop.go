package permute

import (
	"slices"
	"strings"

	"reddington/internal/csrc"
)

// copyBeforeLoop: a loop walks a copy of a pointer, `T *q = p;` in front of it, and the pointer itself is left where it was.
// Visual C++ then moves the value into another register as the loop begins.
func copyBeforeLoop(c *change) bool {
	types := map[string]string{}
	for _, v := range c.f.Func.Params {
		if v.Suffix == "" && strings.HasSuffix(v.Type, "*") {
			types[v.Name] = v.Type
		}
	}
	places := c.places()
	for _, p := range places {
		if s := p.stmt(); s.Kind == csrc.Decl && s.Suffix == "" && strings.HasSuffix(s.Type, "*") {
			types[s.Label] = s.Type
		}
	}
	type use struct {
		at   place
		name string
	}
	var uses []use
	for _, p := range places {
		s := p.stmt()
		if s.Kind != csrc.For && s.Kind != csrc.While && s.Kind != csrc.DoWhile {
			continue
		}
		seen := map[string]bool{}
		c.within(s, func() {
			for _, x := range c.allSlots() {
				if e := *x.at; e.Op == csrc.Name && types[e.Text] != "" && !seen[e.Text] {
					seen[e.Text] = true
					uses = append(uses, use{p, e.Text})
				}
			}
		})
	}
	if len(uses) == 0 {
		return false
	}
	u := uses[c.r.Intn(len(uses))]
	s, name := u.at.stmt(), c.fresh()
	c.within(s, func() { c.rename(u.name, name) })
	l := *u.at.list
	d := &csrc.Stmt{Kind: csrc.Decl, Type: types[u.name], Label: name, E: csrc.N(u.name)}
	*u.at.list = slices.Insert(slices.Clone(l), u.at.at, d)
	return true
}

// within runs do with the function's body cut down to one statement, so that what walks the function sees that one only.
func (c *change) within(s *csrc.Stmt, do func()) {
	body := c.f.Func.Body
	c.f.Func.Body = []*csrc.Stmt{s}
	defer func() { c.f.Func.Body = body }()
	do()
}
