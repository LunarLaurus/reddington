package permute

import "reddington/internal/csrc"

// A variable is live where its value may still be read. Two variables that are live at the same time hold two values, so they
// are not one variable, whatever copies there are between them: "prev = cur; cur = cur->next" needs both.

type set64 []uint64

func (s set64) has(i int) bool { return s[i/64]&(1<<(i%64)) != 0 }
func (s set64) add(i int)      { s[i/64] |= 1 << (i % 64) }

// step is one point of the function: what it reads, what it surely writes, what it may write, and where it goes on.
type step struct {
	use, def, may set64
	next          []*step
	in, out       set64
	from          int // of a plain copy, the variable copied; else -1
}

// graph is the control flow of a function, as far as its locals and parameters go.
type graph struct {
	ids    map[string]int
	steps  []*step
	labels map[string]*step
	taken  set64 // variables whose address is taken
	leave  *step
}

func (g *graph) empty() set64 { return make(set64, (len(g.ids)+63)/64+1) }

func (g *graph) step(next ...*step) *step {
	s := &step{use: g.empty(), def: g.empty(), may: g.empty(), in: g.empty(), out: g.empty(), next: next, from: -1}
	g.steps = append(g.steps, s)
	return s
}

func (g *graph) label(name string) *step {
	if g.labels[name] == nil {
		g.labels[name] = g.step()
	}
	return g.labels[name]
}

// expr adds what an expression does to s. sure is false where it may not be reached: behind && and in a choice.
func (g *graph) expr(s *step, e *csrc.Expr, sure bool) {
	if e == nil {
		return
	}
	name := func(k *csrc.Expr) (int, bool) {
		if k.Op != csrc.Name {
			return 0, false
		}
		i, ok := g.ids[k.Text]
		return i, ok
	}
	switch {
	case e.Op == csrc.Name:
		if i, ok := name(e); ok {
			s.use.add(i)
		}
		return
	case e.Op == csrc.Unary && e.Text == "&":
		if i, ok := name(e.Kids[0]); ok {
			g.taken.add(i)
			s.use.add(i)
			return
		}
	case e.Assigns() && e.Text == "=":
		if i, ok := name(e.Kids[0]); ok {
			s.may.add(i)
			if sure {
				s.def.add(i)
			}
			g.expr(s, e.Kids[1], sure)
			return
		}
	case e.Assigns() || e.Op == csrc.Post || e.Op == csrc.Unary && (e.Text == "++" || e.Text == "--"):
		if i, ok := name(e.Kids[0]); ok {
			s.may.add(i)
		}
	}
	for k, kid := range e.Kids {
		g.expr(s, kid, sure && (k == 0 || e.Op != csrc.Cond && (e.Op != csrc.Binary || e.Text != "&&" && e.Text != "||")))
	}
}

// value is a step that computes e and goes on to next.
func (g *graph) value(e *csrc.Expr, next ...*step) *step {
	s := g.step(next...)
	if e == nil {
		return s
	}
	if e.Op == csrc.Binary && e.Text == "=" && e.Kids[0].Op == csrc.Name {
		if v := uncast(e.Kids[1]); v.Op == csrc.Name {
			if i, ok := g.ids[v.Text]; ok {
				s.from = i
			}
		}
	}
	g.expr(s, e, true)
	return s
}

// list gives the step that a list of statements begins with, when next is what follows it.
func (g *graph) list(l []*csrc.Stmt, next, brk, cont *step) *step {
	for i := len(l) - 1; i >= 0; i-- {
		next = g.stmt(l[i], next, brk, cont)
	}
	return next
}

func (g *graph) stmt(s *csrc.Stmt, next, brk, cont *step) *step {
	switch s.Kind {
	case csrc.Simple:
		return g.value(s.E, next)
	case csrc.Decl:
		if s.E == nil {
			return next
		}
		return g.value(csrc.Bin("=", csrc.N(s.Label), s.E), next)
	case csrc.If:
		return g.value(s.E, g.list(s.Body, next, brk, cont), g.list(s.Else, next, brk, cont))
	case csrc.While:
		head := g.value(s.E, next)
		if one := s.E != nil && s.E.Op == csrc.Number && s.E.Text != "0"; one {
			head.next = nil
		}
		head.next = append(head.next, g.list(s.Body, head, next, head))
		return head
	case csrc.DoWhile:
		test := g.value(s.E, next)
		body := g.list(s.Body, test, next, test)
		test.next = append(test.next, body)
		return body
	case csrc.For:
		head := g.value(s.E, next)
		if s.E == nil {
			head.next = nil
		}
		step := g.value(s.Step, head)
		head.next = append(head.next, g.list(s.Body, step, next, step))
		return g.value(s.Init, head)
	case csrc.Switch:
		head := g.value(s.E, next)
		for i := len(s.Body) - 1; i >= 0; i-- { // each case is a way in
			next2 := next
			if i < len(s.Body)-1 {
				next2 = head.next[len(head.next)-1]
			}
			head.next = append(head.next, g.stmt(s.Body[i], next2, next, cont))
		}
		return head
	case csrc.Return:
		return g.value(s.E, g.leave)
	case csrc.Goto:
		return g.label(s.Label)
	case csrc.Label:
		l := g.label(s.Label)
		l.next = []*step{next}
		return l
	case csrc.Break:
		return brk
	case csrc.Continue:
		return cont
	case csrc.Block:
		return g.list(s.Body, next, brk, cont)
	}
	return next
}

// together tells which two variables of the function are ever live at once.
func (c *change) together() func(x, y string) bool {
	g := &graph{ids: map[string]int{}, labels: map[string]*step{}}
	for i := range c.f.Func.Params {
		g.ids[c.f.Func.Params[i].Name] = len(g.ids)
	}
	params := len(g.ids)
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Decl {
			if _, ok := g.ids[s.Label]; !ok {
				g.ids[s.Label] = len(g.ids)
			}
		}
	}
	g.taken = g.empty()
	g.leave = g.step()
	entry := g.list(c.f.Func.Body, g.leave, g.leave, g.leave)
	for again := true; again; {
		again = false
		for _, s := range g.steps {
			for w := range s.out {
				var out uint64
				for _, n := range s.next {
					out |= n.in[w]
				}
				in := s.use[w] | out&^s.def[w]
				if out != s.out[w] || in != s.in[w] {
					s.out[w], s.in[w], again = out, in, true
				}
			}
		}
	}
	n := len(g.ids)
	with := make([]set64, n)
	for i := range with {
		with[i] = g.empty()
	}
	meet := func(i, j int) {
		if i != j {
			with[i].add(j)
			with[j].add(i)
		}
	}
	for _, s := range g.steps {
		for i := range n {
			if !s.may.has(i) {
				continue
			}
			for j := range n {
				if s.out.has(j) && j != s.from || s.may.has(j) {
					meet(i, j)
				}
			}
		}
	}
	for i := range params {
		for j := range params {
			if entry.in.has(i) && entry.in.has(j) {
				meet(i, j)
			}
		}
	}
	return func(x, y string) bool {
		i, ok := g.ids[x]
		j, ok2 := g.ids[y]
		return !ok || !ok2 || g.taken.has(i) || g.taken.has(j) || with[i].has(j)
	}
}
