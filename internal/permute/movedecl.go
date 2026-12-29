package permute

import "reddington/internal/csrc"

// moveDeclaration: a local with a first value is declared earlier or later among its neighbours, and nothing it passes on
// the way down names it. Visual C++ computes such a value, an address above all, about where it is declared.
func moveDeclaration(c *change) bool {
	type move struct {
		from place
		to   int
	}
	var moves []move
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.Decl || s.E == nil {
			continue
		}
		l := *p.list
		for to := p.at + 1; to < len(l); to++ {
			used := false
			c.within(l[to], func() { used = c.mentions(s.Label) > 0 })
			if used || l[to].Kind == csrc.Label || l[to].Kind == csrc.Case {
				break
			}
			moves = append(moves, move{p, to})
		}
		needs := map[string]bool{}
		c.within(s, func() {
			for _, x := range c.allSlots() {
				if e := *x.at; e.Op == csrc.Name {
					needs[e.Text] = true
				}
			}
		})
		for to := p.at - 1; to >= 0; to-- {
			if l[to].Kind == csrc.Decl && needs[l[to].Label] || l[to].Kind == csrc.Label || l[to].Kind == csrc.Case {
				break
			}
			moves = append(moves, move{p, to})
		}
	}
	if len(moves) == 0 {
		return false
	}
	m := moves[c.r.Intn(len(moves))]
	l, at := *m.from.list, m.from.at
	d := l[at]
	if m.to > at {
		copy(l[at:m.to], l[at+1:m.to+1])
	} else {
		copy(l[m.to+1:at+1], l[m.to:at])
	}
	l[m.to] = d
	return true
}
