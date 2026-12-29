package permute

import "reddington/internal/csrc"

// caseExit changes how one case leaves its switch. When a goto or a return stands behind the switch, "break" in a case
// and that same statement say the same, but Visual C++ does not give them the same code: it can keep another copy of
// a tail that two cases share.
func caseExit(c *change) bool {
	type exit struct {
		s   *csrc.Stmt // the statement to change
		new csrc.Stmt
	}
	var can []exit
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.Switch || p.at+1 >= len(*p.list) {
			continue
		}
		next := (*p.list)[p.at+1]
		if next.Kind != csrc.Goto && (next.Kind != csrc.Return || !plainValue(next.E)) {
			continue
		}
		same := func(t *csrc.Stmt) bool {
			if t.Kind != next.Kind {
				return false
			}
			if t.Kind == csrc.Goto {
				return t.Label == next.Label
			}
			return sameValue(t.E, next.E)
		}
		var walk func(l []*csrc.Stmt)
		walk = func(l []*csrc.Stmt) {
			for _, t := range l {
				switch {
				case t.Kind == csrc.Break:
					can = append(can, exit{t, *next.Clone()})
				case same(t):
					can = append(can, exit{t, csrc.Stmt{Kind: csrc.Break}})
				case t.Kind == csrc.If || t.Kind == csrc.Block:
					walk(t.Body)
					walk(t.Else)
				} // a break inside a loop or another switch leaves that one
			}
		}
		walk(s.Body)
	}
	if len(can) == 0 {
		return false
	}
	e := can[c.r.Intn(len(can))]
	*e.s = e.new
	return true
}

// plainValue says whether an expression reads the same wherever it is said: nothing, a number or a name.
func plainValue(e *csrc.Expr) bool {
	return e == nil || len(e.Kids) == 0
}

func sameValue(a, b *csrc.Expr) bool {
	if a == nil || b == nil {
		return a == b
	}
	return len(a.Kids) == 0 && len(b.Kids) == 0 && a.Op == b.Op && a.Text == b.Text
}
