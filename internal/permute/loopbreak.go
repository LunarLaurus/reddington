package permute

import "reddington/internal/csrc"

// whileBreak: a loop that runs for ever and leaves by the test it begins with is the loop with that test in its head,
// and what a "for" did at the start of each further round stands at the end of its body. A decompiler writes many a
// "while" the first way.
func whileBreak(c *change) bool {
	forever := func(e *csrc.Expr) bool {
		return e == nil || e.Op == csrc.Number && e.Text == "1" || e.Op == csrc.Name && e.Text == "true"
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		if s.Kind != csrc.While && s.Kind != csrc.For || !forever(s.E) || len(s.Body) == 0 || s.Kind == csrc.For && s.Type != "" {
			return false
		}
		first := s.Body[0]
		return first.Kind == csrc.If && len(first.Else) == 0 && len(first.Body) == 1 && first.Body[0].Kind == csrc.Break
	})
	if !ok {
		return false
	}
	s := p.stmt()
	body := s.Body[1:]
	var rounds func(e *csrc.Expr)
	rounds = func(e *csrc.Expr) {
		switch {
		case e == nil:
		case e.Op == csrc.Binary && e.Text == ",":
			rounds(e.Kids[0])
			rounds(e.Kids[1])
		default:
			body = append(body, &csrc.Stmt{Kind: csrc.Simple, E: e})
		}
	}
	rounds(s.Step)
	loop := &csrc.Stmt{Kind: csrc.While, E: not(s.Body[0].E), Body: body}
	list := append([]*csrc.Stmt(nil), (*p.list)[:p.at]...)
	if s.Init != nil {
		list = append(list, &csrc.Stmt{Kind: csrc.Simple, E: s.Init})
	}
	list = append(list, loop)
	list = append(list, (*p.list)[p.at+1:]...)
	*p.list = list
	return true
}
