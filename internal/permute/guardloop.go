package permute

import "reddington/internal/csrc"

// guardLoop moves the test of a "while" loop to the top of its body, or back: "while (c) {...}" and
// "while (1) { if (!c) break; ... }". Both say the same. Visual C++ turns the first into a loop that tests at the
// bottom, and leaves the test of the second at the top.
func guardLoop(c *change) bool {
	forever := func(e *csrc.Expr) bool { return e != nil && e.Op == csrc.Num("1").Op && e.Text == "1" }
	guarded := func(s *csrc.Stmt) bool {
		if len(s.Body) < 2 {
			return false
		}
		g := s.Body[0]
		return g.Kind == csrc.If && len(g.Else) == 0 && len(g.Body) == 1 && g.Body[0].Kind == csrc.Break
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		return s.Kind == csrc.While && (!forever(s.E) || guarded(s))
	})
	if !ok {
		return false
	}
	s := p.stmt()
	if forever(s.E) {
		p.replace(1, &csrc.Stmt{Kind: csrc.While, E: not(s.Body[0].E), Body: s.Body[1:]})
		return true
	}
	out := &csrc.Stmt{Kind: csrc.If, E: not(s.E), Body: []*csrc.Stmt{{Kind: csrc.Break}}}
	p.replace(1, &csrc.Stmt{Kind: csrc.While, E: csrc.Num("1"), Body: append([]*csrc.Stmt{out}, s.Body...)})
	return true
}
