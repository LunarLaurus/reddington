package permute

import "reddington/internal/csrc"

// A loop whose condition has two tests or more shows how the condition was written. Visual C++ turns "while (a && b)" over: the
// end of the loop makes the first test again and jumps to the second. When the condition is a value, which it also is when an
// inline function works it out ("while (list.more())"), the end jumps back to the first test, and a test that cannot change
// stays in the loop.

// truthOf is a condition worked out as a value.
func truthOf(e *csrc.Expr) *csrc.Expr {
	return &csrc.Expr{Op: csrc.Cond, Kids: []*csrc.Expr{e, csrc.Num("1"), csrc.Num("0")}}
}

func isTruth(e *csrc.Expr) bool {
	return e.Op == csrc.Cond && e.Kids[1].Op == csrc.Number && e.Kids[1].Text == "1" && e.Kids[2].Op == csrc.Number && e.Kids[2].Text == "0"
}

// pure reports whether working e out changes nothing.
func pure(e *csrc.Expr) bool {
	if e.Op == csrc.Call || e.Op == csrc.Post || e.Assigns() || e.Op == csrc.Unary && (e.Text == "++" || e.Text == "--") {
		return false
	}
	for _, k := range e.Kids {
		if !pure(k) {
			return false
		}
	}
	return true
}

// tests takes the tests that a round starts with off its statements: conds is what has to hold, before the variables that are
// set between the tests, and rest what follows. leaves tells the way out. When back is not empty, the round is over at the end
// of l only by "goto back".
func (c *change) tests(l []*csrc.Stmt, back string, leaves func(*csrc.Stmt) bool) (conds []*csrc.Expr, before, rest []*csrc.Stmt, ok bool) {
	for {
		j := 0
		for j < len(l) {
			x, v, is := set(l[j])
			if !is || c.local(x) == nil || !pure(v) || uses(v, x) {
				break
			}
			j++
		}
		if j == len(l) || l[j].Kind != csrc.If || len(l[j].Else) > 0 || len(l[j].Body) == 0 {
			break
		}
		s, e := l[j], (*csrc.Expr)(nil)
		next := l[j+1:]
		switch {
		case len(s.Body) == 1 && leaves(s.Body[0]):
			e = not(s.E)
		case back != "" && j == len(l)-1 && within(s.Body, back):
			e, next = s.E, s.Body
		}
		if e == nil || !pure(e) {
			break
		}
		before = append(before, l[:j]...)
		for i := len(before) - 1; i >= 0; i-- {
			x, v, _ := set(before[i])
			e = with(e, x, v)
		}
		conds, l = append(conds, e), next
	}
	if back == "" {
		return conds, before, l, true
	}
	if len(l) == 0 || !goesOn(l) {
		return nil, nil, nil, false
	}
	return conds, before, l, true
}

// goesOn reports whether l always ends with a jump: nothing runs on behind its end.
func goesOn(l []*csrc.Stmt) bool {
	switch s := last(l); {
	case s == nil:
		return false
	case s.Kind == csrc.Goto || s.Kind == csrc.Return:
		return true
	default:
		return s.Kind == csrc.If && goesOn(s.Body) && goesOn(s.Else)
	}
}

// valueHabit: "L: if (a) { if (b) { ...; goto L; } }" is "while (a && b ? 1 : 0) { ... }".
func valueHabit(c *change) bool {
	for _, p := range c.places() {
		s, l := p.stmt(), *p.list
		var conds []*csrc.Expr
		var before, rest []*csrc.Stmt
		n, ok := 1, false
		leaves := func(at place) func(*csrc.Stmt) bool {
			return func(t *csrc.Stmt) bool {
				return t.Kind == csrc.Break || (t.Kind == csrc.Goto || t.Kind == csrc.Return) && c.follows(at, 1, t)
			}
		}
		switch {
		case s.Kind == csrc.While && !isTruth(s.E):
			conds, before, rest, ok = c.tests(s.Body, "", leaves(p))
			conds = append([]*csrc.Expr{s.E}, conds...)
		case endless(s):
			conds, before, rest, ok = c.tests(s.Body, "", leaves(p))
		case s.Kind == csrc.Label && p.next() != nil && p.next().Kind == csrc.If:
			end := -1 // the last statement of the loop
			for i := p.at + 1; i < len(l); i++ {
				if within(l[i:i+1], s.Label) {
					end = i
				}
			}
			if end < 0 || c.jumpsTo(s.Label) != jumpsIn(l[p.at+1:end+1], s.Label) {
				continue
			}
			out := leaves(place{p.list, end})
			conds, before, rest, ok = c.tests(l[p.at+1:end+1], s.Label, func(t *csrc.Stmt) bool { return t.Kind != csrc.Break && out(t) })
			n = end + 1 - p.at
		}
		if !ok || len(conds) < 2 {
			continue
		}
		e := conds[0]
		for _, k := range conds[1:] {
			e = csrc.Bin("&&", e, k)
		}
		w := &csrc.Stmt{Kind: csrc.While, E: truthOf(e), Body: append(append([]*csrc.Stmt(nil), before...), rest...)}
		if s.Kind == csrc.Label {
			if !rounds(w.Body, s.Label) {
				continue
			}
			w.Body = flat(w.Body)
		}
		p.replace(n, w)
		for i := len(before) - 1; i >= 0; i-- { // what only the tests read
			if x, _, _ := set(w.Body[i]); c.mentions(x) == 1 {
				w.Body = append(w.Body[:i:i], w.Body[i+1:]...)
			}
		}
		return true
	}
	return false
}

// jumpsTo counts the gotos to a label.
func (c *change) jumpsTo(label string) int { return jumpsIn(c.f.Func.Body, label) }

func jumpsIn(l []*csrc.Stmt, label string) int {
	n := 0
	for _, s := range l {
		if s.Kind == csrc.Goto && s.Label == label {
			n++
		}
		n += jumpsIn(s.Body, label) + jumpsIn(s.Else, label)
	}
	return n
}

// rounds makes "continue" of every goto to the label, and reports whether it could: in an inner loop that would be another round.
func rounds(l []*csrc.Stmt, label string) bool {
	for _, s := range l {
		inner := s.Kind == csrc.While || s.Kind == csrc.For || s.Kind == csrc.DoWhile
		if inner && jumpsIn(s.Body, label) > 0 {
			return false
		}
	}
	for i, s := range l {
		if s.Kind == csrc.Goto && s.Label == label {
			l[i] = &csrc.Stmt{Kind: csrc.Continue}
		}
		if !rounds(s.Body, label) || !rounds(s.Else, label) {
			return false
		}
	}
	return true
}

// flat writes the statements of a loop without the "continue"s that only skip the rest: "if (x) continue; s;" is "if (!x) { s; }".
func flat(l []*csrc.Stmt) []*csrc.Stmt {
	if n := len(l); n > 0 && l[n-1].Kind == csrc.Continue {
		l = l[:n-1]
	}
	for i, s := range l {
		if s.Kind != csrc.If {
			continue
		}
		rest := l[i+1:]
		label := false
		for _, t := range rest {
			label = label || t.Kind == csrc.Label
		}
		if len(s.Else) == 0 && len(rest) > 0 && len(s.Body) > 0 && last(s.Body).Kind == csrc.Continue && !label {
			n := &csrc.Stmt{Kind: csrc.If, E: s.E, Body: s.Body[:len(s.Body)-1], Else: flat(rest)}
			if len(n.Body) == 0 {
				n.E, n.Body, n.Else = not(s.E), n.Else, nil
			}
			return append(l[:i:i], n)
		}
		if len(rest) == 0 {
			s.Body, s.Else = flat(s.Body), flat(s.Else)
			if len(s.Body) == 0 && len(s.Else) > 0 {
				s.E, s.Body, s.Else = not(s.E), s.Else, nil
			}
		}
	}
	return l
}

// within reports whether a goto to the label stands in l.
func within(l []*csrc.Stmt, label string) bool {
	for _, s := range l {
		if s.Kind == csrc.Goto && s.Label == label || within(s.Body, label) || within(s.Else, label) {
			return true
		}
	}
	return false
}

// valueCondition makes a value of a loop's condition, or takes one back.
func valueCondition(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		return (s.Kind == csrc.While || s.Kind == csrc.For) && s.E != nil && (isTruth(s.E) || s.E.Op == csrc.Binary && (s.E.Text == "&&" || s.E.Text == "||"))
	})
	if !ok {
		return false
	}
	s := p.stmt()
	if isTruth(s.E) {
		s.E = s.E.Kids[0]
	} else {
		s.E = truthOf(s.E)
	}
	return true
}
