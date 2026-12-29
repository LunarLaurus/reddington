package permute

import (
	"strconv"

	"reddington/internal/csrc"
)

// chooser answers the choices of a rewrite. A *rand.Rand is one that answers by chance.
type chooser interface {
	Intn(n int) int
	Float64() float64
}

// change is one attempt at a rewrite: the file it may change, and the source of its choices.
type change struct {
	f   *csrc.File
	r   chooser
	hot map[*csrc.Stmt]float64 // the statements whose code is wrong, and how much; nil when that is not known
}

// aim makes the choices of a change prefer places by their heat, which is in the order of places.
func (c *change) aim(heat []float64) {
	if heat == nil || c.r.Intn(4) == 0 { // one change in four goes anywhere: the cause can lie far from what is wrong
		return
	}
	c.hot = map[*csrc.Stmt]float64{}
	for i, p := range c.places() {
		if i < len(heat) && heat[i] > 0 {
			c.hot[p.stmt()] = heat[i]
		}
	}
}

// choose picks one of n places, those with heat before all others.
func (c *change) choose(n int, stmt func(int) *csrc.Stmt) int {
	total := 0.0
	for i := 0; i < n && c.hot != nil; i++ {
		total += c.hot[stmt(i)]
	}
	if total == 0 {
		return c.r.Intn(n)
	}
	x := c.r.Float64() * total
	for i := 0; i < n; i++ {
		if x -= c.hot[stmt(i)]; x < 0 {
			return i
		}
	}
	return n - 1
}

// place is a statement and the list that holds it.
type place struct {
	list *[]*csrc.Stmt
	at   int
}

func (p place) stmt() *csrc.Stmt { return (*p.list)[p.at] }

// next is the statement behind p in its list, or nil.
func (p place) next() *csrc.Stmt {
	if p.at+1 < len(*p.list) {
		return (*p.list)[p.at+1]
	}
	return nil
}

func (p place) insert(offset int, s ...*csrc.Stmt) {
	l := *p.list
	i := p.at + offset
	out := make([]*csrc.Stmt, 0, len(l)+len(s))
	out = append(append(append(out, l[:i]...), s...), l[i:]...)
	*p.list = out
}

// replace puts s where n statements from p on were.
func (p place) replace(n int, s ...*csrc.Stmt) {
	l := *p.list
	out := make([]*csrc.Stmt, 0, len(l)+len(s))
	out = append(append(append(out, l[:p.at]...), s...), l[p.at+n:]...)
	*p.list = out
}

// places lists every statement, a statement before the ones inside it.
func (c *change) places() []place {
	var out []place
	var walk func(l *[]*csrc.Stmt)
	walk = func(l *[]*csrc.Stmt) {
		for i, s := range *l {
			out = append(out, place{l, i})
			if len(s.Body) > 0 {
				walk(&s.Body)
			}
			if len(s.Else) > 0 {
				walk(&s.Else)
			}
		}
	}
	walk(&c.f.Func.Body)
	return out
}

func (c *change) pick(ps []place, keep func(place) bool) (place, bool) {
	var ok []place
	for _, p := range ps {
		if keep(p) {
			ok = append(ok, p)
		}
	}
	if len(ok) == 0 {
		return place{}, false
	}
	return ok[c.choose(len(ok), func(i int) *csrc.Stmt { return ok[i].stmt() })], true
}

func (c *change) one(n int) bool {
	if e, ok := c.r.(*every); ok { // however seldom chance would do it, it is one of two choices
		return e.Intn(2) == 0
	}
	return c.r.Intn(n) == 0
}

// slot is an expression and the pointer that holds it.
type slot struct {
	at     **csrc.Expr
	in     place
	stored bool // the left side of an assignment, the operand of & ++ --, or the structure of a member: no value can stand there
}

// slots lists every expression of a statement, the statements inside it left out, outer ones first.
func slots(p place) []slot {
	var out []slot
	var walk func(at **csrc.Expr, stored bool)
	walk = func(at **csrc.Expr, stored bool) {
		e := *at
		if e == nil {
			return
		}
		out = append(out, slot{at, p, stored})
		for i := range e.Kids {
			walk(&e.Kids[i], i == 0 && (e.Op == csrc.Dot || e.Assigns() || e.Op == csrc.Post ||
				e.Op == csrc.Unary && (e.Text == "&" || e.Text == "++" || e.Text == "--")))
		}
	}
	s := p.stmt()
	walk(&s.Init, false)
	walk(&s.E, false)
	walk(&s.Step, false)
	return out
}

// allSlots lists the expressions of the whole function.
func (c *change) allSlots() []slot {
	var out []slot
	for _, p := range c.places() {
		out = append(out, slots(p)...)
	}
	return out
}

func (c *change) pickSlot(keep func(slot) bool) (slot, bool) {
	var ok []slot
	for _, s := range c.allSlots() {
		if keep(s) {
			ok = append(ok, s)
		}
	}
	if len(ok) == 0 {
		return slot{}, false
	}
	return ok[c.choose(len(ok), func(i int) *csrc.Stmt { return ok[i].in.stmt() })], true
}

// local reports whether name is a local variable that is not an array or a structure.
func (c *change) local(name string) *csrc.Stmt { return declared(c.f.Func.Body, name) }

// declared finds the declaration of a local. It is asked for every name, so it makes no list of the statements.
func declared(l []*csrc.Stmt, name string) *csrc.Stmt {
	for _, s := range l {
		if s.Kind == csrc.Decl && s.Label == name {
			return s
		}
	}
	for _, s := range l {
		if len(s.Body) > 0 {
			if d := declared(s.Body, name); d != nil {
				return d
			}
		}
		if len(s.Else) > 0 {
			if d := declared(s.Else, name); d != nil {
				return d
			}
		}
	}
	return nil
}

func (c *change) param(name string) *csrc.Var {
	for i := range c.f.Func.Params {
		if c.f.Func.Params[i].Name == name {
			return &c.f.Func.Params[i]
		}
	}
	return nil
}

// set is "name = value;": the name and the value, or false.
func set(s *csrc.Stmt) (string, *csrc.Expr, bool) {
	if s == nil {
		return "", nil, false
	}
	if s.Kind == csrc.Simple && s.E.Op == csrc.Binary && s.E.Text == "=" && s.E.Kids[0].Op == csrc.Name {
		return s.E.Kids[0].Text, s.E.Kids[1], true
	}
	return "", nil, false
}

func assign(name string, v *csrc.Expr) *csrc.Stmt {
	return &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("=", csrc.N(name), v)}
}

// uncast is an expression without the casts around it.
func uncast(e *csrc.Expr) *csrc.Expr {
	for e.Op == csrc.Cast {
		e = e.Kids[0]
	}
	return e
}

func uses(e *csrc.Expr, name string) bool {
	if e == nil {
		return false
	}
	if e.Op == csrc.Name && e.Text == name {
		return true
	}
	for _, k := range e.Kids {
		if uses(k, name) {
			return true
		}
	}
	return false
}

// rename gives every use of a name another name.
func (c *change) rename(from, to string) {
	for _, s := range c.allSlots() {
		if (*s.at).Op == csrc.Name && (*s.at).Text == from {
			*s.at = csrc.N(to)
		}
	}
}

// fresh is a local name that the function does not have.
func (c *change) fresh() string {
	used := map[string]bool{}
	for _, p := range c.f.Func.Params {
		used[p.Name] = true
	}
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Decl {
			used[s.Label] = true
		}
	}
	for i := 0; ; i++ {
		if n := "v" + strconv.Itoa(i); !used[n] {
			return n
		}
	}
}

func (c *change) declare(ty, name string) {
	d := &csrc.Stmt{Kind: csrc.Decl, Type: ty, Label: name}
	c.f.Func.Body = append([]*csrc.Stmt{d}, c.f.Func.Body...)
}

func (c *change) typeOf(e *csrc.Expr) string { return c.f.TypeOf(e) }

var opposite = map[string]string{"==": "!=", "!=": "==", "<": ">=", ">=": "<", ">": "<=", "<=": ">"}
var mirrored = map[string]string{"==": "==", "!=": "!=", "<": ">", ">": "<", "<=": ">=", ">=": "<="}

// not is the opposite of a condition.
func not(e *csrc.Expr) *csrc.Expr {
	switch {
	case e.Op == csrc.Unary && e.Text == "!":
		return e.Kids[0]
	case e.Op == csrc.Binary && (e.Text == "&&" || e.Text == "||"):
		other := map[string]string{"&&": "||", "||": "&&"}[e.Text]
		return csrc.Bin(other, not(e.Kids[0]), not(e.Kids[1]))
	case e.Op == csrc.Binary && opposite[e.Text] != "":
		return csrc.Bin(opposite[e.Text], e.Kids[0], e.Kids[1])
	}
	return csrc.Un("!", e)
}

// leaves reports whether control never runs past the statement.
func leaves(s *csrc.Stmt) bool {
	if s == nil {
		return false
	}
	switch s.Kind {
	case csrc.Return, csrc.Goto, csrc.Break, csrc.Continue:
		return true
	}
	return false
}

func last(l []*csrc.Stmt) *csrc.Stmt {
	if len(l) == 0 {
		return nil
	}
	return l[len(l)-1]
}

func sameStmt(a, b *csrc.Stmt) bool {
	return a != nil && b != nil && csrc.StmtText([]*csrc.Stmt{a}) == csrc.StmtText([]*csrc.Stmt{b})
}

// tidy drops the locals nobody uses, the labels nobody jumps to and the code nothing reaches.
func tidy(f *csrc.File) {
	c := &change{f: f}
	for {
		used, targets := map[string]bool{}, map[string]bool{}
		for _, p := range c.places() {
			if s := p.stmt(); s.Kind == csrc.Goto {
				targets[s.Label] = true
			}
			for _, s := range slots(p) {
				if (*s.at).Op == csrc.Name {
					used[(*s.at).Text] = true
				}
			}
		}
		done := true
		var walk func(l []*csrc.Stmt) []*csrc.Stmt
		walk = func(l []*csrc.Stmt) []*csrc.Stmt {
			out := l[:0:0]
			dead := false
			for _, s := range l {
				if s.Kind == csrc.Label && targets[s.Label] || s.Kind == csrc.Case {
					dead = false
				}
				if s.Kind == csrc.Decl && !used[s.Label] && (s.Label != unusedName || s.E == nil) || s.Kind == csrc.Label && !targets[s.Label] ||
					dead && s.Kind != csrc.Decl && !holdsLabel(s, targets) {
					done = false
					continue
				}
				if s.Kind == csrc.Empty && len(l) > 1 && (len(out) == 0 || last(out).Kind != csrc.Label) {
					done = false
					continue
				}
				if s.Body != nil {
					s.Body = walk(s.Body)
				}
				if s.Else != nil {
					s.Else = walk(s.Else)
				}
				out = append(out, s)
				dead = dead || leaves(s)
			}
			return out
		}
		f.Func.Body = walk(f.Func.Body)
		if done {
			break
		}
	}
	// a label needs a statement behind it, and a return at the end of a void function says nothing
	var end func(l *[]*csrc.Stmt)
	end = func(l *[]*csrc.Stmt) {
		if s := last(*l); s != nil && s.Kind == csrc.Label {
			*l = append(*l, &csrc.Stmt{Kind: csrc.Empty})
		}
		for _, s := range *l {
			end(&s.Body)
			end(&s.Else)
		}
	}
	if s := last(f.Func.Body); s != nil && s.Kind == csrc.Return && s.E == nil {
		f.Func.Body = f.Func.Body[:len(f.Func.Body)-1]
	}
	end(&f.Func.Body)
}

func holdsLabel(s *csrc.Stmt, targets map[string]bool) bool {
	if s.Kind == csrc.Label && targets[s.Label] || s.Kind == csrc.Case {
		return true
	}
	for _, l := range [][]*csrc.Stmt{s.Body, s.Else} {
		for _, k := range l {
			if holdsLabel(k, targets) {
				return true
			}
		}
	}
	return false
}
