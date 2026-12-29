package permute

import (
	"sort"
	"strings"

	"reddington/internal/csrc"
)

// A step of the flow graph of a function: what it does and where it goes on. A jump does nothing and has one way on.
type flowStep struct {
	does string
	jump bool
	to   []*flowStep
}

type flow struct {
	labels map[string]*flowStep
	ok     bool
}

func (g *flow) label(name string) *flowStep {
	if g.labels[name] == nil {
		g.labels[name] = &flowStep{jump: true}
	}
	return g.labels[name]
}

// after is where a statement can go other than to the statement behind it.
type after struct{ brk, cont, ret *flowStep }

func (g *flow) list(l []*csrc.Stmt, next *flowStep, a after) *flowStep {
	for i := len(l) - 1; i >= 0; i-- {
		next = g.stmt(l[i], next, a)
	}
	return next
}

// test is the choice that a condition makes, with "!", "&&" and "||" taken apart and each comparison in one form.
func (g *flow) test(e *csrc.Expr, yes, no *flowStep) *flowStep {
	for {
		switch {
		case e.Op == csrc.Unary && e.Text == "!":
			e, yes, no = e.Kids[0], no, yes
			continue
		case e.Op == csrc.Binary && e.Text == "&&":
			return g.test(e.Kids[0], g.test(e.Kids[1], yes, no), no)
		case e.Op == csrc.Binary && e.Text == "||":
			return g.test(e.Kids[0], yes, g.test(e.Kids[1], yes, no))
		case e.Op == csrc.Binary && (e.Text == "!=" || e.Text == "==") && e.Kids[1].Op == csrc.Number && e.Kids[1].Text == "0":
			if e.Text == "==" {
				yes, no = no, yes
			}
			e = e.Kids[0]
			continue
		case e.Op == csrc.Binary && e.Text == "!=":
			e, yes, no = csrc.Bin("==", e.Kids[0], e.Kids[1]), no, yes
		case e.Op == csrc.Binary && e.Text == ">=":
			e, yes, no = csrc.Bin("<", e.Kids[0], e.Kids[1]), no, yes
		case e.Op == csrc.Binary && e.Text == "<=":
			e, yes, no = csrc.Bin(">", e.Kids[0], e.Kids[1]), no, yes
		case e.Op == csrc.Number && e.Text == "1":
			return yes
		case e.Op == csrc.Number && e.Text == "0":
			return no
		}
		return &flowStep{does: "if " + e.String(), to: []*flowStep{yes, no}}
	}
}

func (g *flow) do(does string, next *flowStep) *flowStep {
	return &flowStep{does: does, to: []*flowStep{next}}
}

func (g *flow) stmt(s *csrc.Stmt, next *flowStep, a after) *flowStep {
	switch s.Kind {
	case csrc.Simple:
		return g.do(s.E.String(), next)
	case csrc.Decl:
		if s.E == nil {
			return next
		}
		return g.do(s.Label+" = "+s.E.String(), next)
	case csrc.Empty:
		return next
	case csrc.Block:
		return g.list(s.Body, next, a)
	case csrc.If:
		return g.test(s.E, g.list(s.Body, next, a), g.list(s.Else, next, a))
	case csrc.While, csrc.DoWhile:
		top := &flowStep{jump: true}
		test := &flowStep{jump: true}
		body := g.list(s.Body, test, after{next, test, a.ret})
		test.to = []*flowStep{g.test(s.E, top, next)}
		top.to = []*flowStep{body}
		if s.Kind == csrc.DoWhile {
			return top
		}
		return test
	case csrc.For:
		top, turn := &flowStep{jump: true}, &flowStep{jump: true}
		body := g.list(s.Body, turn, after{next, turn, a.ret})
		head := body
		if s.E != nil {
			head = g.test(s.E, body, next)
		}
		top.to = []*flowStep{head}
		turn.to = []*flowStep{top}
		if s.Step != nil {
			turn.to = []*flowStep{g.do(s.Step.String(), top)}
		}
		if s.Init != nil {
			return g.do(s.Type+" "+s.Init.String(), top)
		}
		return top
	case csrc.Switch:
		inner := after{next, a.cont, a.ret}
		at := next
		var cases []string
		var ways []*flowStep
		other := next
		for i := len(s.Body) - 1; i >= 0; i-- {
			c := s.Body[i]
			if c.Kind != csrc.Case {
				at = g.stmt(c, at, inner)
				continue
			}
			if c.E == nil {
				other = at
				continue
			}
			cases = append(cases, c.E.String())
			ways = append(ways, at)
		}
		// the order in which the cases are written does nothing
		order := make([]int, len(cases))
		for i := range order {
			order[i] = i
		}
		sort.Slice(order, func(i, j int) bool { return cases[order[i]] < cases[order[j]] })
		names, to := make([]string, len(order)), make([]*flowStep, len(order))
		for i, k := range order {
			names[i], to[i] = cases[k], ways[k]
		}
		return &flowStep{does: "switch " + s.E.String() + " " + strings.Join(names, ","), to: append(to, other)}
	case csrc.Return:
		if s.E == nil {
			return a.ret
		}
		return &flowStep{does: "return " + s.E.String()}
	case csrc.Goto:
		return &flowStep{jump: true, to: []*flowStep{g.label(s.Label)}}
	case csrc.Label:
		l := g.label(s.Label)
		l.to = []*flowStep{next}
		return l
	case csrc.Break:
		if a.brk != nil {
			return a.brk
		}
	case csrc.Continue:
		if a.cont != nil {
			return a.cont
		}
	}
	g.ok = false
	return next
}

// arrive follows jumps to the step that does something. A circle of jumps is a loop that does nothing for ever.
func arrive(s *flowStep, spin *flowStep) *flowStep {
	seen := map[*flowStep]bool{}
	for s != nil && s.jump {
		if seen[s] || len(s.to) != 1 {
			return spin
		}
		seen[s] = true
		s = s.to[0]
	}
	return s
}

// SameFlow reports whether two sources do the same things in the same order under the same tests, however their gotos,
// ifs and loops spell that out. Expressions are compared as they are written. It may say no for two that are equal.
func SameFlow(x, y *csrc.File) bool {
	build := func(f *csrc.File) (*flowStep, bool) {
		g := &flow{labels: map[string]*flowStep{}, ok: true}
		end := &flowStep{does: "end"}
		first := g.list(f.Func.Body, end, after{ret: end})
		return first, g.ok
	}
	a, okA := build(x)
	b, okB := build(y)
	if !okA || !okB {
		return false
	}
	spin := &flowStep{does: "spin"}
	seen := map[[2]*flowStep]bool{}
	todo := [][2]*flowStep{{a, b}}
	for len(todo) > 0 {
		p := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		p[0], p[1] = arrive(p[0], spin), arrive(p[1], spin)
		if p[0] == nil || p[1] == nil {
			return false
		}
		if seen[p] {
			continue
		}
		seen[p] = true
		if p[0].does != p[1].does || len(p[0].to) != len(p[1].to) {
			return false
		}
		for i := range p[0].to {
			todo = append(todo, [2]*flowStep{p[0].to[i], p[1].to[i]})
		}
	}
	return true
}
