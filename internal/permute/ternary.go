package permute

import "reddington/internal/csrc"

// armsToTernary: the compiler gives both ways of a "?:" in the middle of the code their own copy of what follows it. Two
// arms of an if that differ in one value only are that one statement written once: "if (c) { f(a); g(); return; } f(b);
// g();" is "f(c ? a : b); g();".
//
// The rewrite keeps the meaning: the value that differs is the first statement of both arms, so the condition is
// evaluated before anything else of them, and the condition has no side effect of its own. The last "return;" of the first
// arm is left out only in the body of the function, where the end of the other arm is a return too.
func armsToTernary(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.If || !readsOnly(s.E) {
			continue
		}
		then, other, taken := s.Body, s.Else, 1
		if len(other) == 0 {
			other = (*p.list)[p.at+1:]
			taken += len(other)
			// A function that gives nothing back may leave its last "return" out. Only the end of the function's own body is
			// the end of the function: behind a loop's or a branch's list the code goes on.
			if n := len(then); n == len(other)+1 && then[n-1].Kind == csrc.Return && then[n-1].E == nil &&
				p.list == &c.f.Func.Body {
				then = then[:n-1]
			} else if n == 0 || then[n-1].Kind != csrc.Return {
				continue
			}
		}
		if merged := oneList(s.E, then, other); merged != nil {
			p.replace(taken, merged...)
			return true
		}
	}
	return false
}

// readsOnly reports whether evaluating e does nothing but read: no call, no assignment, no ++ or --.
func readsOnly(e *csrc.Expr) bool {
	if e == nil {
		return true
	}
	switch {
	case e.Op == csrc.Call, e.Op == csrc.Post, e.Assigns(), e.Op == csrc.Unary && (e.Text == "++" || e.Text == "--"):
		return false
	}
	for _, k := range e.Kids {
		if !readsOnly(k) {
			return false
		}
	}
	return true
}

// oneList is the two lists as one, when they are alike but for one value in their first statement; nil when they are not.
func oneList(cond *csrc.Expr, a, b []*csrc.Stmt) []*csrc.Stmt {
	if len(a) != len(b) || len(a) == 0 {
		return nil
	}
	out, differs := make([]*csrc.Stmt, len(a)), false
	for i, x := range a {
		y := b[i]
		if csrc.StmtText(a[i:i+1]) == csrc.StmtText(b[i:i+1]) {
			out[i] = x
			continue
		}
		if i > 0 || x.Kind != y.Kind || x.E == nil || y.E == nil || x.Kind != csrc.Simple && x.Kind != csrc.Return {
			return nil
		}
		m := *x
		m.E = oneValue(cond, x.E, y.E)
		out[i], differs = &m, true
	}
	if !differs {
		return nil
	}
	return out
}

// oneValue is x and y as one expression with a "?:" at the smallest part in which they differ.
func oneValue(cond, x, y *csrc.Expr) *csrc.Expr {
	if x.Op == y.Op && x.Text == y.Text && len(x.Kids) == len(y.Kids) {
		at, n := -1, 0
		for i := range x.Kids {
			if !x.Kids[i].Equal(y.Kids[i]) {
				at, n = i, n+1
			}
		}
		// What is assigned to and what is called stay as they are.
		if n == 1 && (at != 0 || x.Op != csrc.Call && !x.Assigns()) {
			m := x.Clone()
			m.Kids[at] = oneValue(cond, x.Kids[at], y.Kids[at])
			return m
		}
	}
	return &csrc.Expr{Op: csrc.Cond, Kids: []*csrc.Expr{cond.Clone(), x.Clone(), y.Clone()}}
}
