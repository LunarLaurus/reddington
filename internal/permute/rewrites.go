package permute

import (
	mathbits "math/bits"
	"math/rand"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"reddington/internal/csrc"
)

// Mutate returns a copy of f with one random rewrite, and the rewrite's name, or nil when none applied.
func Mutate(f *csrc.File, r *rand.Rand) (*csrc.File, string) { return mutate(f, nil, r, false) }

// mostDraws is how many changes mutate draws to find one that reaches a wrong statement.
const mostDraws = 6

// mutate is Mutate that prefers the places with the most heat. Many rewrites choose their own place, so beside aiming
// those that ask, a change that leaves every wrong statement as it was is drawn again. With keep it makes no rewrite
// that may change what the function does.
func mutate(f *csrc.File, heat []float64, r *rand.Rand, keep bool) (*csrc.File, string) {
	var want []string
	if heat != nil && r.Intn(4) != 0 { // one change in four goes anywhere: the cause can lie far from what is wrong
		want = wrongStatements(f, heat)
	}
	var out *csrc.File
	var by string
	for draw := 0; draw < mostDraws; draw++ {
		g, name := mutateOnce(f, heat, r, keep)
		if name == "" {
			continue
		}
		if out, by = g, name; len(want) == 0 || touches(g, want) {
			break
		}
	}
	return out, by
}

// mutateOnce draws one rewrite of f.
func mutateOnce(f *csrc.File, heat []float64, r *rand.Rand, keep bool) (*csrc.File, string) {
	tries := 12
	if keep {
		tries = 60 // most picks fall on a rewrite that is left out
	}
	for try := 0; try < tries; try++ {
		n := r.Intn(totalWeight)
		for _, w := range table {
			if n -= w.weight; n >= 0 {
				continue
			}
			if keep && !keepsMeaning(w.name) {
				break
			}
			c := &change{f: f.Clone(), r: r}
			c.aim(heat)
			if w.tree(c) {
				tidy(c.f)
				return c.f, w.name
			}
			break
		}
	}
	return nil, ""
}

// inPlace gives each statement of a file as text, together with the one before it, so that a move counts as a change.
func inPlace(f *csrc.File) []string {
	ps := (&change{f: f}).places()
	out, before := make([]string, len(ps)), ""
	for i, p := range ps {
		text := csrc.StmtText([]*csrc.Stmt{p.stmt()})
		out[i], before = before+"\x00"+text, text
	}
	return out
}

// wrongStatements are the statements with at least half the most heat.
func wrongStatements(f *csrc.File, heat []float64) []string {
	most := 0.0
	for _, h := range heat {
		most = max(most, h)
	}
	if most == 0 {
		return nil
	}
	all := inPlace(f)
	var out []string
	for i, h := range heat {
		if i < len(all) && h >= most/2 {
			out = append(out, all[i])
		}
	}
	return out
}

// touches reports whether g no longer holds one of the wanted statements where it stood.
func touches(g *csrc.File, want []string) bool {
	have := map[string]int{}
	for _, s := range inPlace(g) {
		have[s]++
	}
	for _, s := range want {
		if have[s] == 0 {
			return true
		}
		have[s]--
	}
	return false
}

// mergeCopy: "x = y;" of two locals makes them one variable.
func mergeCopy(c *change) bool { return c.mergeCopy(func(x, y string) bool { return true }) }

func (c *change) mergeCopy(may func(x, y string) bool) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		x, v, ok := set(p.stmt())
		if !ok || c.local(x) == nil {
			return false
		}
		v = uncast(v)
		return v.Op == csrc.Name && (c.local(v.Text) != nil || c.param(v.Text) != nil) && may(x, v.Text)
	})
	if !ok {
		return false
	}
	x, v, _ := set(p.stmt())
	y := uncast(v).Text
	p.replace(1)
	if c.local(y) != nil && c.one(2) {
		x, y = y, x
	}
	if x != y {
		was, is := c.typeOf(csrc.N(x)), c.typeOf(csrc.N(y))
		if was != is && (csrc.Pointer(was) || csrc.Pointer(is)) {
			for _, s := range c.allSlots() { // what reads it still needs the type it had
				if e := *s.at; e.Op == csrc.Name && e.Text == x && !s.stored {
					*s.at = &csrc.Expr{Op: csrc.Cast, Text: was, Kids: []*csrc.Expr{csrc.N(x)}}
				}
			}
			c.rename(x, y)
			c.f.Convert()
		} else {
			c.rename(x, y)
		}
	}
	return true
}

func mergeCopies(c *change) bool {
	n := 0
	// A flag and a pointer that share a register are two variables: only the search may try that.
	alike := func(x, y string) bool { return c.typeOf(csrc.N(x)) == c.typeOf(csrc.N(y)) }
	for n < 30 {
		both := c.together()
		if !c.mergeCopy(func(x, y string) bool { return alike(x, y) && !both(x, y) }) {
			break
		}
		n++
	}
	return n > 0
}

// stepOf reads "p = (T *)((int)p + k)" and "p += k" of a pointer, with k in bytes.
func (c *change) stepOf(e *csrc.Expr) (string, int64, bool) {
	if e == nil || e.Op != csrc.Binary || e.Text != "=" || e.Kids[0].Op != csrc.Name || !csrc.Pointer(c.typeOf(e.Kids[0])) {
		return "", 0, false
	}
	v := uncast(e.Kids[1])
	if v.Op != csrc.Binary || v.Text != "+" || e.Kids[1].Op != csrc.Cast || v.Kids[0].Op != csrc.Cast || !uncast(v.Kids[0]).Equal(e.Kids[0]) || v.Kids[1].Op != csrc.Number {
		return "", 0, false
	}
	k, err := strconv.ParseInt(v.Kids[1].Text, 0, 64)
	return e.Kids[0].Text, k, err == nil && k > 0
}

// readAfterStep: "v = p->f8; p = p + 8;" reads the member of the next element ahead of the step, as the compiler does for
// "p++; v = p->f0;". The variable is then mostly one that is always p->f0, and goes too (rereadValue).
func readAfterStep(c *change) bool {
	type found struct {
		read, step place
		name       string
	}
	var all []found
	for _, p := range c.places() {
		_, v, ok := set(p.stmt())
		if !ok || v.Op != csrc.Arrow || v.Kids[0].Op != csrc.Name {
			continue
		}
		off, err := strconv.ParseInt(strings.TrimPrefix(v.Text, "f"), 16, 64)
		if err != nil {
			continue
		}
		for j := p.at + 1; j < len(*p.list) && j < p.at+4; j++ {
			q := place{p.list, j}
			if q.stmt().Kind != csrc.Simple {
				if q.stmt().Kind == csrc.If && len(q.stmt().Else) == 0 { // the way out between them
					continue
				}
				break
			}
			if x, k, ok := c.stepOf(q.stmt().E); ok && x == v.Kids[0].Text {
				if name := "f" + strconv.FormatInt(off-k, 16); k <= off && c.f.Member(c.typeOf(v.Kids[0]), name) != nil {
					all = append(all, found{p, q, name})
				}
				break
			}
		}
	}
	if len(all) == 0 {
		return false
	}
	f := all[c.r.Intn(len(all))]
	step := f.step.stmt()
	f.step.replace(1)
	_, v, _ := set(f.read.stmt())
	v.Text = f.name
	f.read.insert(0, step)
	if !c.one(4) {
		rereadValue(c)
	}
	c.f.Convert()
	return true
}

// ownPointer: "*(int *)(d + (int)p)" with d = s - p is how the compiler walks two pointers with one step. The second one comes back:
// it starts at s and steps where p does.
func ownPointer(c *change) bool {
	type found struct {
		s    slot
		p    string
		from *csrc.Expr
		ty   string
	}
	var all []found
	for _, s := range c.allSlots() {
		e := *s.at
		if e.Op != csrc.Unary || e.Text != "*" || e.Kids[0].Op != csrc.Cast {
			continue
		}
		v := uncast(e.Kids[0])
		if v.Op != csrc.Binary || v.Text != "+" {
			continue
		}
		for k := range 2 {
			p, d := uncast(v.Kids[k]), uncast(v.Kids[1-k])
			if p.Op != csrc.Name || d.Op != csrc.Binary || d.Text != "-" || !uncast(d.Kids[1]).Equal(p) || c.local(p.Text) == nil && c.param(p.Text) == nil {
				continue
			}
			all = append(all, found{s, p.Text, d.Kids[0], e.Kids[0].Text})
		}
	}
	if len(all) == 0 {
		return false
	}
	f := all[c.r.Intn(len(all))]
	loop := place{}
	for _, q := range c.places() { // the outermost loop that holds it
		if k := q.stmt().Kind; k == csrc.While || k == csrc.DoWhile || k == csrc.For {
			if contains(q.stmt(), *f.s.at) {
				loop = q
				break
			}
		}
	}
	if loop.list == nil {
		return false
	}
	name := c.fresh()
	text := (*f.s.at).String()
	for _, s := range c.allSlots() {
		if (*s.at).String() == text {
			*s.at = csrc.Un("*", csrc.N(name))
		}
	}
	stepped := false
	for again := true; again; {
		again = false
		for _, q := range c.places() {
			if x, k, ok := c.stepOf(q.stmt().E); ok && q.stmt().Kind == csrc.Simple && x == f.p && contains(loop.stmt(), q.stmt().E) {
				size := map[string]int64{"int *": 4, "unsigned int *": 4, "short *": 2, "unsigned short *": 2, "char *": 1, "unsigned char *": 1}[f.ty]
				if n := q.next(); size == 0 || k%size != 0 || n != nil && n.E != nil && uses(n.E, name) && n.Kind == csrc.Simple && n.E.Op == csrc.Binary && n.E.Text == "+=" {
					continue
				}
				q.insert(1, &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("+=", csrc.N(name), csrc.Num(strconv.FormatInt(k/size, 10)))})
				stepped, again = true, true
				break
			}
		}
	}
	if !stepped {
		return false
	}
	loop.insert(0, assign(name, &csrc.Expr{Op: csrc.Cast, Text: f.ty, Kids: []*csrc.Expr{f.from.Clone()}}))
	c.declare(f.ty, name)
	return true
}

// contains reports whether an expression stands in a statement or in one inside it.
func contains(s *csrc.Stmt, e *csrc.Expr) bool {
	var in func(x *csrc.Expr) bool
	in = func(x *csrc.Expr) bool {
		if x == nil {
			return false
		}
		if x == e {
			return true
		}
		return slices.ContainsFunc(x.Kids, in)
	}
	inside := func(t *csrc.Stmt) bool { return contains(t, e) }
	return in(s.E) || in(s.Init) || in(s.Step) || slices.ContainsFunc(s.Body, inside) || slices.ContainsFunc(s.Else, inside)
}

// rereadValue: a variable that is given the same expression each time goes, and the expression stands wherever it was read. That is
// how "while (p->next != x) p = p->next;" comes back from code that keeps p->next in a register.
func rereadValue(c *change) bool {
	given, count, others := map[string]string{}, map[string]int{}, map[string]bool{}
	var order []string
	for _, p := range c.places() {
		x, v, ok := set(p.stmt())
		if !ok || c.local(x) == nil {
			continue
		}
		t := v.String()
		if have, seen := given[x]; !seen {
			given[x] = t
			order = append(order, x)
		} else if have != t {
			others[x] = true
		}
		count[x]++
		others[x] = others[x] || uses(v, x)
	}
	stores := map[string]int{}
	for _, s := range c.allSlots() {
		if e := *s.at; e.Op == csrc.Name && s.stored {
			stores[e.Text]++
		}
	}
	keep := order[:0]
	for _, x := range order {
		others[x] = others[x] || stores[x] != count[x] // x++, or its address
		if count[x] > 1 && !others[x] {
			keep = append(keep, x)
		}
	}
	if len(keep) == 0 {
		return false
	}
	x := keep[c.r.Intn(len(keep))]
	var value *csrc.Expr
	for {
		gone := false
		for _, p := range c.places() {
			if y, v, ok := set(p.stmt()); ok && y == x {
				value = v
				p.replace(1)
				gone = true
				break
			}
		}
		if !gone {
			break
		}
	}
	for _, p := range c.places() {
		for _, s := range slots(p) {
			if e := *s.at; e.Op == csrc.Name && e.Text == x {
				*s.at = value.Clone()
			}
		}
	}
	return true
}

// inlineValue: the value of "v = e;" stands where v was used, at the first use or at all of them.
func inlineValue(c *change) bool {
	ps := c.places()
	p, ok := c.pick(ps, func(p place) bool {
		x, v, ok := set(p.stmt())
		return ok && c.local(x) != nil && !uses(v, x)
	})
	if !ok {
		return false
	}
	x, v, _ := set(p.stmt())
	first, all, seen, hits := c.one(2), true, false, 0
	for _, q := range ps {
		if q == p {
			seen = true
			continue
		}
		if !seen {
			continue
		}
		if y, _, ok := set(q.stmt()); ok && y == x && !uses(q.stmt().E.Kids[1], x) {
			all = false
			break
		}
		here := 0
		for _, s := range slots(q) {
			if e := *s.at; e.Op == csrc.Name && e.Text == x && !s.stored && (!first || hits == 0) {
				*s.at = v.Clone()
				here++
			} else if e.Op == csrc.Name && e.Text == x {
				all = false
			}
		}
		hits += here
	}
	if hits == 0 {
		return false
	}
	if all && !first || !c.readElsewhere(x, p) || c.one(4) {
		p.replace(1)
	}
	return true
}

// readElsewhere reports whether a statement other than p reads name.
func (c *change) readElsewhere(name string, p place) bool {
	for _, q := range c.places() {
		if q == p {
			continue
		}
		for _, s := range slots(q) {
			if (*s.at).Op == csrc.Name && (*s.at).Text == name && !s.stored {
				return true
			}
		}
	}
	return false
}

// splitVariable: one definition of a local, and the uses up to the next one, get a variable of their own.
func splitVariable(c *change) bool {
	ps := c.places()
	p, ok := c.pick(ps, func(p place) bool { x, _, ok := set(p.stmt()); return ok && c.local(x) != nil })
	if !ok {
		return false
	}
	x, _, _ := set(p.stmt())
	d, n := c.local(x), c.fresh()
	p.stmt().E.Kids[0] = csrc.N(n)
	seen := false
	for _, q := range ps {
		if q == p {
			seen = true
			continue
		}
		if !seen {
			continue
		}
		if y, _, ok := set(q.stmt()); ok && y == x {
			break
		}
		for _, s := range slots(q) {
			if (*s.at).Op == csrc.Name && (*s.at).Text == x {
				*s.at = csrc.N(n)
			}
		}
	}
	c.declare(d.Type, n)
	return true
}

// reachRE finds the words of a type that say where an object is, not what it holds.
var reachRE = regexp.MustCompile(`\s*\b(__far|__near|__huge|__based\(__segname\("\w+"\)\)|const)`)

// nameValue: an expression gets a variable, in front of the statement that uses it.
func nameValue(c *change) bool {
	s, ok := c.pickSlot(func(s slot) bool {
		st, e := s.in.stmt(), *s.at
		if s.stored || st.Kind == csrc.Decl || st.Kind == csrc.Case || st.Kind == csrc.While || st.Kind == csrc.DoWhile || st.Kind == csrc.For {
			return false
		}
		if st.Kind == csrc.Simple && s.at == &st.E {
			return false
		}
		switch e.Op {
		case csrc.Name:
			return strings.HasPrefix(e.Text, "g_") || c.param(e.Text) != nil && c.one(4)
		case csrc.Number:
			return st.Kind != csrc.Return && !strings.HasPrefix(e.Text, `"`)
		case csrc.Binary:
			return !e.Assigns() && e.Text != ","
		case csrc.Arrow, csrc.Dot, csrc.Call, csrc.Index, csrc.Cast, csrc.Unary:
			return true
		}
		return false
	})
	if !ok {
		return false
	}
	e, n := *s.at, c.fresh()
	ty := c.typeOf(e)
	if ty == "void" || strings.Contains(ty, "(") {
		return false
	}
	if !strings.Contains(ty, "*") { // how the table is reached says nothing about a variable that holds one of its values
		ty = strings.TrimSpace(reachRE.ReplaceAllString(ty, ""))
	}
	if strings.HasSuffix(ty, "char") && c.one(2) {
		ty = "int"
	}
	*s.at = csrc.N(n)
	if c.one(2) { // and where the same value is read later in the same list
		for i := s.in.at; i < len(*s.in.list); i++ {
			q := place{s.in.list, i}
			for _, t := range slots(q) {
				if !t.stored && (*t.at).Equal(e) {
					*t.at = csrc.N(n)
				}
			}
		}
	}
	if c.one(2) { // and under the statement: what a condition reads, its arms often read again
		st := s.in.stmt()
		for _, l := range []*[]*csrc.Stmt{&st.Body, &st.Else} {
			replaceRead(l, e, n)
		}
	}
	s.in.insert(0, assign(n, e))
	c.declare(ty, n)
	return true
}

// replaceRead puts the variable n wherever the statements of l, or those inside them, read e.
func replaceRead(l *[]*csrc.Stmt, e *csrc.Expr, n string) {
	for i, st := range *l {
		for _, t := range slots(place{l, i}) {
			if !t.stored && (*t.at).Equal(e) {
				*t.at = csrc.N(n)
			}
		}
		replaceRead(&st.Body, e, n)
		replaceRead(&st.Else, e, n)
	}
}

func swapStatements(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		n := p.next()
		return p.stmt().Kind == csrc.Simple && n != nil && n.Kind == csrc.Simple
	})
	if !ok {
		return false
	}
	l := *p.list
	i, j := p.at, p.at+1
	for j+1 < len(l) && l[j+1].Kind == csrc.Simple && c.one(3) {
		j++
	}
	if c.one(2) {
		s := l[i]
		copy(l[i:j], l[i+1:j+1])
		l[j] = s
	} else {
		s := l[j]
		copy(l[i+1:j+1], l[i:j])
		l[i] = s
	}
	return true
}

// swapDeclarations: two locals are declared in the other order. One with a first value may only pass its neighbour, and only
// when neither value reads the other variable.
// declarationSwaps lists every two declarations that may change places.
func declarationSwaps(c *change) [][2]place {
	var plain []place
	var pairs [][2]place
	for _, p := range c.places() {
		s, n := p.stmt(), p.next()
		if s.Kind != csrc.Decl {
			continue
		}
		if s.E == nil {
			plain = append(plain, p)
		}
		if n != nil && n.Kind == csrc.Decl && (s.E != nil || n.E != nil) && (s.E == nil || !uses(s.E, n.Label)) && (n.E == nil || !uses(n.E, s.Label)) {
			pairs = append(pairs, [2]place{p, {p.list, p.at + 1}})
		}
	}
	for i, a := range plain {
		for _, b := range plain[i+1:] {
			pairs = append(pairs, [2]place{a, b})
		}
	}
	return pairs
}

// swapped swaps the two declarations.
func swapped(p [2]place) {
	a, b := p[0], p[1]
	(*a.list)[a.at], (*b.list)[b.at] = (*b.list)[b.at], (*a.list)[a.at]
}

func swapDeclarations(c *change) bool {
	pairs := declarationSwaps(c)
	if len(pairs) == 0 {
		return false
	}
	p := pairs[c.r.Intn(len(pairs))]
	swapped(p)
	return true
}

func (c *change) label(name string) (place, bool) {
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Label && s.Label == name {
			return p, true
		}
	}
	return place{}, false
}

// copyTail: the code a goto leads to, up to where it leaves, stands in the goto's place.
func copyTail(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.Goto })
	if !ok {
		return false
	}
	t, ok := c.label(p.stmt().Label)
	if !ok {
		return false
	}
	var tail []*csrc.Stmt
	l := *t.list
	for i := t.at + 1; ; i++ {
		switch {
		case i == len(l):
			if t.list != &c.f.Func.Body {
				return false
			}
			tail = append(tail, &csrc.Stmt{Kind: csrc.Return})
		case l[i].Kind == csrc.Label:
			tail = append(tail, &csrc.Stmt{Kind: csrc.Goto, Label: l[i].Label})
		case l[i].Kind == csrc.Empty:
			continue
		default:
			tail = append(tail, l[i].Clone())
		}
		if len(tail) > 14 {
			return false
		}
		if leaves(last(tail)) {
			break
		}
	}
	if s := tail[0]; s.Kind == csrc.Goto && s.Label == p.stmt().Label {
		return false
	}
	p.replace(1, tail...)
	return true
}

// gotoToIf: "if (c) goto L; ... L:" becomes "if (!c) { ... } L:", with an else when the code in between jumps past more.
func gotoToIf(c *change) bool {
	end := func(p place, name string) int {
		for i := p.at + 1; i < len(*p.list); i++ {
			if s := (*p.list)[i]; s.Kind == csrc.Label && s.Label == name {
				return i
			}
		}
		return -1
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		return s.Kind == csrc.If && len(s.Else) == 0 && len(s.Body) == 1 && s.Body[0].Kind == csrc.Goto && end(p, s.Body[0].Label) >= 0
	})
	if !ok {
		return false
	}
	s, l := p.stmt(), *p.list
	k := end(p, s.Body[0].Label)
	inner := append([]*csrc.Stmt(nil), l[p.at+1:k]...)
	for _, x := range inner {
		if x.Kind == csrc.Label && c.one(2) {
			return false
		}
	}
	if g := last(inner); g != nil && g.Kind == csrc.Goto && !c.one(3) {
		if j := end(place{p.list, k}, g.Label); j >= 0 {
			other := append([]*csrc.Stmt(nil), l[k:j]...)
			p.replace(j-p.at, &csrc.Stmt{Kind: csrc.If, E: not(s.E), Body: inner[:len(inner)-1], Else: other})
			return true
		}
	}
	p.replace(k-p.at, &csrc.Stmt{Kind: csrc.If, E: not(s.E), Body: inner})
	return true
}

// joinConditions: two ifs that do the same become one with ||, an if inside an if becomes one with &&.
func joinConditions(c *change) bool {
	or := func(p place) bool {
		a, b := p.stmt(), p.next()
		return a.Kind == csrc.If && b != nil && b.Kind == csrc.If && len(a.Else) == 0 && len(b.Else) == 0 && len(a.Body) == 1 &&
			len(b.Body) == 1 && sameStmt(a.Body[0], b.Body[0])
	}
	and := func(p place) bool {
		a := p.stmt()
		return a.Kind == csrc.If && len(a.Else) == 0 && len(a.Body) == 1 && a.Body[0].Kind == csrc.If && len(a.Body[0].Else) == 0
	}
	p, ok := c.pick(c.places(), func(p place) bool { return or(p) || and(p) })
	if !ok {
		return false
	}
	a := p.stmt()
	if and(p) {
		p.replace(1, &csrc.Stmt{Kind: csrc.If, E: csrc.Bin("&&", a.E, a.Body[0].E), Body: a.Body[0].Body})
		return true
	}
	p.replace(2, &csrc.Stmt{Kind: csrc.If, E: csrc.Bin("||", a.E, p.next().E), Body: a.Body})
	return true
}

func splitCondition(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		if s.Kind != csrc.If || s.E.Op != csrc.Binary || len(s.Else) > 0 {
			return false
		}
		return s.E.Text == "&&" || s.E.Text == "||" && len(s.Body) == 1 && leaves(s.Body[0])
	})
	if !ok {
		return false
	}
	s := p.stmt()
	a, b := s.E.Kids[0], s.E.Kids[1]
	if s.E.Text == "&&" {
		p.replace(1, &csrc.Stmt{Kind: csrc.If, E: a, Body: []*csrc.Stmt{{Kind: csrc.If, E: b, Body: s.Body}}})
	} else {
		p.replace(1, &csrc.Stmt{Kind: csrc.If, E: a, Body: csrc.CloneList(s.Body)}, &csrc.Stmt{Kind: csrc.If, E: b, Body: s.Body})
	}
	return true
}

// splitEveryOr splits each "if (a || b)" whose arm leaves, however many there are.
func splitEveryOr(c *change) bool {
	split := false
	for range 64 { // a bound, far above any condition a function holds
		p, ok := c.pick(c.places(), func(p place) bool {
			s := p.stmt()
			return s.Kind == csrc.If && len(s.Else) == 0 && s.E.Text == "||" && len(s.Body) == 1 && leaves(s.Body[0])
		})
		if !ok {
			break
		}
		s := p.stmt()
		p.replace(1, &csrc.Stmt{Kind: csrc.If, E: s.E.Kids[0], Body: csrc.CloneList(s.Body)},
			&csrc.Stmt{Kind: csrc.If, E: s.E.Kids[1], Body: s.Body})
		split = true
	}
	return split
}

// flipIf: the arms of an if change places; so do an arm that leaves and the code behind it, when that leaves too.
func flipIf(c *change) bool {
	rest := func(p place) int {
		s := p.stmt()
		if s.Kind != csrc.If || len(s.Else) > 0 || !leaves(last(s.Body)) {
			return -1
		}
		for i := p.at + 1; i < len(*p.list) && i < p.at+12; i++ {
			switch q := (*p.list)[i]; {
			case q.Kind == csrc.Label:
				return -1
			case leaves(q):
				return i
			}
		}
		return -1
	}
	p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.If && len(p.stmt().Else) > 0 || rest(p) > 0 })
	if !ok {
		return false
	}
	s := p.stmt()
	if len(s.Else) > 0 {
		s.E, s.Body, s.Else = not(s.E), s.Else, s.Body
		return true
	}
	k := rest(p)
	behind := append([]*csrc.Stmt(nil), (*p.list)[p.at+1:k+1]...)
	p.replace(k+1-p.at, append([]*csrc.Stmt{{Kind: csrc.If, E: not(s.E), Body: behind}}, s.Body...)...)
	return true
}

// armReturn: an arm of an if says "return;" where control would end the function anyway, or stops saying it. Some
// compilers write a jump for it.
func armReturn(c *change) bool {
	type arm struct{ at *[]*csrc.Stmt }
	var arms []arm
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.If && p.list == &c.f.Func.Body && p.at == len(*p.list)-1 {
			for _, a := range []*[]*csrc.Stmt{&s.Body, &s.Else} {
				if l := last(*a); l != nil && (l.Kind != csrc.Return || l.E == nil) {
					arms = append(arms, arm{a})
				}
			}
		}
	}
	if len(arms) == 0 {
		return false
	}
	a := arms[c.r.Intn(len(arms))].at
	if last(*a).Kind == csrc.Return {
		*a = (*a)[:len(*a)-1]
	} else {
		*a = append(*a, &csrc.Stmt{Kind: csrc.Return})
	}
	return true
}

// tailOut: with an arm that leaves, the other arm's last statement moves behind the if. The jump over that arm then
// lands on it.
func tailOut(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		return s.Kind == csrc.If && len(s.Else) > 0 && leaves(last(s.Body)) && leaves(last(s.Else))
	})
	if !ok {
		return false
	}
	s := p.stmt()
	tail := last(s.Else)
	s.Else = s.Else[:len(s.Else)-1]
	p.insert(1, tail)
	return true
}

// flipConditional: the arms of a ?: exchanged. MSVC 6 keeps the order the arms are written in, so `c ? a : b` and
// `c == 0 ? b : a` can differ in size. A condition that is not a comparison also gets the `== 0` form.
func flipConditional(c *change) bool {
	s, ok := c.pickSlot(func(s slot) bool { return (*s.at).Op == csrc.Cond })
	if !ok {
		return false
	}
	e := *s.at
	cond := not(e.Kids[0])
	if cond.Op == csrc.Unary && cond.Text == "!" && c.one(2) {
		cond = csrc.Bin("==", e.Kids[0], csrc.Num("0"))
	}
	*s.at = &csrc.Expr{Op: csrc.Cond, Kids: []*csrc.Expr{cond, e.Kids[2], e.Kids[1]}}
	return true
}

// unwrapElse: an else behind an arm that leaves needs no else; or the code behind such an arm gets one.
func unwrapElse(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.If && leaves(last(p.stmt().Body)) })
	if !ok {
		return false
	}
	s := p.stmt()
	if len(s.Else) > 0 {
		other := s.Else
		s.Else = nil
		p.insert(1, other...)
		return true
	}
	l := *p.list
	if p.at+1 >= len(l) {
		return false
	}
	for _, q := range l[p.at+1:] {
		if q.Kind == csrc.Label || q.Kind == csrc.Case {
			return false
		}
	}
	s.Else = append([]*csrc.Stmt(nil), l[p.at+1:]...)
	*p.list = l[:p.at+1]
	return true
}

// shareTail: the last statement of both arms moves behind the if, or the one behind it moves into both.
func shareTail(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.If && len(p.stmt().Else) > 0 })
	if !ok {
		return false
	}
	s := p.stmt()
	if a, b := last(s.Body), last(s.Else); sameStmt(a, b) {
		s.Body, s.Else = s.Body[:len(s.Body)-1], s.Else[:len(s.Else)-1]
		p.insert(1, a)
		return true
	}
	if n := p.next(); n != nil && (n.Kind == csrc.Simple || n.Kind == csrc.Return || n.Kind == csrc.If && len(n.Else) == 0) {
		other := n.Clone() // each arm ends by itself, a guarded statement too
		s.Body, s.Else = append(s.Body, n), append(s.Else, other)
		place{p.list, p.at + 1}.replace(1)
		return true
	}
	return false
}

func mirrorComparison(c *change) bool {
	s, ok := c.pickSlot(func(s slot) bool { return (*s.at).Op == csrc.Binary && mirrored[(*s.at).Text] != "" })
	if !ok {
		return false
	}
	e := *s.at
	if e.Kids[1].Op == csrc.Number {
		n, err := strconv.ParseInt(e.Kids[1].Text, 0, 64)
		if err != nil {
			return false
		}
		op, d := "", int64(0)
		switch e.Text {
		case "<":
			op, d = "<=", -1
		case ">":
			op, d = ">=", 1
		case "<=":
			op, d = "<", 1
		case ">=":
			op, d = ">", -1
		default:
			return false
		}
		*s.at = csrc.Bin(op, e.Kids[0], number(n+d))
		return true
	}
	*s.at = csrc.Bin(mirrored[e.Text], e.Kids[1], e.Kids[0])
	return true
}

func number(n int64) *csrc.Expr {
	if n < 0 {
		return csrc.Un("-", csrc.Num(strconv.FormatInt(-n, 10)))
	}
	return csrc.Num(strconv.FormatInt(n, 10))
}

var plainTypes = []string{"int", "unsigned int", "char", "unsigned char", "short", "unsigned short", "long", "unsigned long"}

// systemSigns are the type names of the system headers, each with the built-in type of its size and the other sign. A
// draft keeps them from a decompiler or a prototype, and the sign they chose may not be the program's.
var systemSigns = map[string]string{"DWORD": "long", "LONG": "unsigned long", "WORD": "int", "UINT": "int", "BYTE": "char"}

func plain(ty string) bool {
	for _, t := range plainTypes {
		if t == ty {
			return true
		}
	}
	_, system := systemSigns[ty]
	return system
}

func otherSign(ty string) string {
	if other, ok := systemSigns[ty]; ok {
		return other
	}
	if strings.HasPrefix(ty, "unsigned ") {
		return strings.TrimPrefix(ty, "unsigned ")
	}
	return "unsigned " + ty
}

// changeType: a local, a parameter, a result, a member or a global gets another plain type. Members and globals only
// change their sign, because their size is a fact.
func changeType(c *change) bool {
	any := func() string { return plainTypes[c.r.Intn(len(plainTypes))] }
	fn := c.f.Func
	drop := func() { // an older prototype of the function itself would disagree
		for _, it := range c.f.Items {
			if it.Kind == csrc.Proto && it.V.Name == fn.Name {
				it.Kind, it.Text = csrc.Raw, ""
			}
		}
	}
	switch k := c.r.Intn(12); {
	case k < 4:
		p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.Decl && plain(p.stmt().Type) })
		if !ok {
			return false
		}
		p.stmt().Type = any()
	case k < 7:
		var ms []*csrc.Var
		used := map[string]bool{}
		for _, s := range c.allSlots() {
			if e := *s.at; e.Op == csrc.Arrow || e.Op == csrc.Dot {
				used[e.Text] = true
			}
		}
		for _, it := range c.f.Items {
			for i := range it.Members {
				if m := &it.Members[i]; plain(m.Type) && used[m.Name] {
					ms = append(ms, m)
				}
			}
		}
		if len(ms) == 0 {
			return false
		}
		m := ms[c.r.Intn(len(ms))]
		m.Type = otherSign(m.Type)
	case k < 8:
		var gs []*csrc.Item
		for _, it := range c.f.Items {
			if it.Kind == csrc.Global && plain(it.V.Type) {
				gs = append(gs, it)
			}
		}
		if len(gs) == 0 {
			return false
		}
		g := gs[c.r.Intn(len(gs))]
		g.V.Type = otherSign(g.V.Type)
	case k < 10:
		if !plain(fn.Ret) && fn.Ret != "void" || strings.Contains(fn.Name, "::") && c.one(2) {
			return false
		}
		old := fn.Ret
		fn.Ret = any()
		if i := strings.Index(fn.Name, "::"); i > 0 { // the class declares it as well
			for _, it := range c.f.Items {
				for j := range it.Members {
					if m := &it.Members[j]; strings.HasPrefix(m.Raw, old+" ") && strings.Contains(m.Raw, fn.Name[i+2:]+"(") {
						m.Raw = fn.Ret + strings.TrimPrefix(m.Raw, old)
					}
				}
			}
		}
		drop()
	case k < 11:
		if len(fn.Params) == 0 || strings.Contains(fn.Name, "::") {
			return false
		}
		p := &fn.Params[c.r.Intn(len(fn.Params))]
		if !plain(p.Type) {
			return false
		}
		p.Type = any()
		drop()
	default:
		var ps []*csrc.Item
		for _, it := range c.f.Items {
			if it.Kind == csrc.Proto && plain(it.Ret) {
				ps = append(ps, it)
			}
		}
		if len(ps) == 0 {
			return false
		}
		ps[c.r.Intn(len(ps))].Ret = plainTypes[c.r.Intn(5)]
	}
	return true
}

// changeCast: a value is read as another type, one is no longer, or the value a local starts with or is given is written with
// the local's own type before it.
func changeCast(c *change) bool {
	if c.one(3) {
		if p, ok := c.pick(c.places(), func(p place) bool { v, t := given(c, p.stmt()); return v != nil && plain(t) }); ok {
			v, t := given(c, p.stmt())
			*v = &csrc.Expr{Op: csrc.Cast, Text: t, Kids: []*csrc.Expr{*v}}
			return true
		}
	}
	if !c.one(3) {
		if s, ok := c.pickSlot(func(s slot) bool { return (*s.at).Op == csrc.Cast && plain((*s.at).Text) }); ok {
			if e := *s.at; c.one(3) {
				*s.at = &csrc.Expr{Op: csrc.Cast, Text: plainTypes[c.r.Intn(len(plainTypes))], Kids: e.Kids}
			} else {
				*s.at = e.Kids[0]
			}
			return true
		}
	}
	s, ok := c.pickSlot(func(s slot) bool {
		e := *s.at
		return !s.stored && (e.Op == csrc.Name && (c.local(e.Text) != nil || c.param(e.Text) != nil) || e.Op == csrc.Arrow) && plain(c.typeOf(e))
	})
	if !ok {
		return false
	}
	*s.at = &csrc.Expr{Op: csrc.Cast, Text: plainTypes[1+c.r.Intn(3)], Kids: []*csrc.Expr{*s.at}}
	return true
}

// given is where the value stands that a statement gives a local, and the type of that local. A value that already has a
// type before it is none.
func given(c *change, s *csrc.Stmt) (**csrc.Expr, string) {
	v, name := &s.E, s.Label
	if s.Kind == csrc.Simple && s.E.Op == csrc.Binary && s.E.Text == "=" && s.E.Kids[0].Op == csrc.Name {
		v, name = &s.E.Kids[1], s.E.Kids[0].Text
	} else if s.Kind != csrc.Decl || s.Suffix != "" {
		return nil, ""
	}
	d := c.local(name)
	if d == nil || *v == nil || (*v).Op == csrc.Cast {
		return nil, ""
	}
	return v, c.typeOf(csrc.N(name))
}

// returnDirectly: "x = e; ... return x;" returns e where it was found.
func returnDirectly(c *change) bool {
	var names []string
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Return && s.E != nil && s.E.Op == csrc.Name && c.local(s.E.Text) != nil {
			names = append(names, s.E.Text)
		}
	}
	if len(names) == 0 {
		return false
	}
	x, n := names[c.r.Intn(len(names))], 0
	for _, p := range c.places() {
		y, v, ok := set(p.stmt())
		if !ok || y != x {
			continue
		}
		next := p.next()
		if next != nil && next.Kind == csrc.Goto {
			if t, ok := c.label(next.Label); ok {
				next = t.next()
			}
		}
		if next != nil && next.Kind == csrc.Return && next.E != nil && next.E.Op == csrc.Name && next.E.Text == x {
			(*p.list)[p.at] = &csrc.Stmt{Kind: csrc.Return, E: v}
			n++
		}
	}
	return n > 0
}

// returnShared: several returns become one, behind a label.
func returnShared(c *change) bool {
	var rs []place
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Return && s.E != nil {
			rs = append(rs, p)
		}
	}
	if len(rs) < 2 || c.f.Func.Ret == "void" || c.f.Func.Ret == "" || last(c.f.Func.Body).Kind != csrc.Return {
		return false
	}
	n := c.fresh()
	for i := len(rs) - 1; i >= 0; i-- { // from the end, so that the places in front stay right
		p := rs[i]
		v := p.stmt().E
		if p.list == &c.f.Func.Body && p.at == len(*p.list)-1 {
			p.replace(1, assign(n, v), &csrc.Stmt{Kind: csrc.Label, Label: "out"}, &csrc.Stmt{Kind: csrc.Return, E: csrc.N(n)})
		} else {
			p.replace(1, assign(n, v), &csrc.Stmt{Kind: csrc.Goto, Label: "out"})
		}
	}
	c.declare(c.f.Func.Ret, n)
	return true
}

func returnTruth(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		return p.stmt().Kind == csrc.Return && p.stmt().E != nil && uncast(p.stmt().E).Op == csrc.Call
	})
	if !ok {
		return false
	}
	if s := p.stmt(); c.one(3) {
		s.E = csrc.Un("!", s.E)
	} else {
		s.E = csrc.Bin("!=", s.E, csrc.Num("0"))
	}
	return true
}

// changeLoop: one form of loop becomes another.
func changeLoop(c *change) bool {
	back := func(p place) int { // the goto that closes a loop which starts at the label p
		s := p.stmt()
		if s.Kind != csrc.Label {
			return -1
		}
		found, n := -1, 0
		for _, q := range c.places() {
			if t := q.stmt(); t.Kind == csrc.Goto && t.Label == s.Label {
				n++
			}
		}
		for i := p.at + 1; i < len(*p.list); i++ {
			t := (*p.list)[i]
			if t.Kind == csrc.Goto && t.Label == s.Label || t.Kind == csrc.If && len(t.Else) == 0 && len(t.Body) > 0 &&
				last(t.Body).Kind == csrc.Goto && last(t.Body).Label == s.Label {
				found = i
			}
		}
		if n != 1 {
			return -1
		}
		return found
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		k := p.stmt().Kind
		return k == csrc.While || k == csrc.DoWhile || k == csrc.For || back(p) > 0
	})
	if !ok {
		return false
	}
	s, l := p.stmt(), *p.list
	yes := csrc.Num("1")
	switch s.Kind {
	case csrc.Label:
		k := back(p)
		inner := append([]*csrc.Stmt(nil), l[p.at+1:k]...)
		if t := l[k]; t.Kind == csrc.If && len(t.Body) == 1 {
			p.replace(k+1-p.at, &csrc.Stmt{Kind: csrc.DoWhile, E: t.E, Body: inner})
		} else if t.Kind == csrc.If {
			// if (c) { step; goto L; }: the loop goes on after a step
			inner = append(inner, &csrc.Stmt{Kind: csrc.If, E: not(t.E), Body: []*csrc.Stmt{{Kind: csrc.Break}}})
			inner = append(inner, t.Body[:len(t.Body)-1]...)
			p.replace(k+1-p.at, &csrc.Stmt{Kind: csrc.For, Body: inner})
		} else {
			p.replace(k+1-p.at, &csrc.Stmt{Kind: csrc.For, Body: inner})
		}
	case csrc.DoWhile:
		// "if (x) { do ... while (x); }" is a while
		for _, q := range c.places() {
			o := q.stmt()
			if o.Kind != csrc.If || len(o.Else) > 0 || p.list != &o.Body || p.at != len(o.Body)-1 {
				continue
			}
			if c.one(4) {
				break
			}
			q.replace(1, append(append([]*csrc.Stmt(nil), o.Body[:p.at]...), &csrc.Stmt{Kind: csrc.While, E: s.E, Body: s.Body})...)
			return true
		}
		s.Body = append(s.Body, &csrc.Stmt{Kind: csrc.If, E: not(s.E), Body: []*csrc.Stmt{{Kind: csrc.Break}}})
		p.replace(1, &csrc.Stmt{Kind: csrc.For, Body: s.Body})
	case csrc.While:
		if n := len(s.Body); n > 1 && s.Body[n-1].Kind == csrc.Simple && c.one(2) {
			step := s.Body[n-1].E
			f := &csrc.Stmt{Kind: csrc.For, E: s.E, Step: step, Body: s.Body[:n-1]}
			if p.at > 0 && l[p.at-1].Kind == csrc.Simple {
				f.Init = l[p.at-1].E
				place{p.list, p.at - 1}.replace(2, f)
			} else {
				p.replace(1, f)
			}
			return true
		}
		p.replace(1, &csrc.Stmt{Kind: csrc.If, E: s.E.Clone(), Body: []*csrc.Stmt{{Kind: csrc.DoWhile, E: s.E, Body: s.Body}}})
	case csrc.For:
		if s.Type != "" {
			return false
		}
		if s.E == nil {
			if b := s.Body; len(b) > 1 && last(b).Kind == csrc.If && len(last(b).Body) == 1 && last(b).Body[0].Kind == csrc.Break && len(last(b).Else) == 0 {
				p.replace(1, &csrc.Stmt{Kind: csrc.DoWhile, E: not(last(b).E), Body: b[:len(b)-1]})
				return true
			}
			if b := s.Body; len(b) > 1 && b[0].Kind == csrc.If && len(b[0].Body) == 1 && b[0].Body[0].Kind == csrc.Break && len(b[0].Else) == 0 {
				p.replace(1, &csrc.Stmt{Kind: csrc.While, E: not(b[0].E), Body: b[1:]})
				return true
			}
			p.replace(1, &csrc.Stmt{Kind: csrc.While, E: yes, Body: s.Body})
			return true
		}
		w := &csrc.Stmt{Kind: csrc.While, E: s.E, Body: s.Body}
		if s.Step != nil {
			w.Body = append(w.Body, &csrc.Stmt{Kind: csrc.Simple, E: s.Step})
		}
		if s.Init != nil {
			p.replace(1, &csrc.Stmt{Kind: csrc.Simple, E: s.Init}, w)
		} else {
			p.replace(1, w)
		}
	}
	return true
}

// loopStep: the last statement of a for's body joins its step, or the parts of the step change places; and the statement
// in front of the loop joins its start.
func loopStep(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.For && p.stmt().Type == "" })
	if !ok {
		return false
	}
	s := p.stmt()
	join := func(a, b *csrc.Expr) *csrc.Expr {
		if a == nil {
			return b
		}
		if b == nil {
			return a
		}
		return csrc.Bin(",", a, b)
	}
	switch n := len(s.Body); {
	case n > 1 && s.Body[n-1].Kind == csrc.Simple && c.one(2):
		if e := s.Body[n-1].E; c.one(2) {
			s.Step = join(e, s.Step)
		} else {
			s.Step = join(s.Step, e)
		}
		s.Body = s.Body[:n-1]
	case s.Step != nil && s.Step.Op == csrc.Binary && s.Step.Text == "," && c.one(2):
		s.Step.Kids[0], s.Step.Kids[1] = s.Step.Kids[1], s.Step.Kids[0]
	case s.Step != nil && c.one(3):
		s.Body, s.Step = append(s.Body, &csrc.Stmt{Kind: csrc.Simple, E: s.Step}), nil
	case p.at > 0 && (*p.list)[p.at-1].Kind == csrc.Simple:
		s.Init = join((*p.list)[p.at-1].E, s.Init)
		place{p.list, p.at - 1}.replace(1)
	default:
		return false
	}
	return true
}

func commutes(op string) bool {
	switch op {
	case "+", "*", "&", "|", "^":
		return true
	}
	return false
}

// swapOperands: a + b and b + a.
func swapOperands(c *change) bool {
	s, ok := c.pickSlot(func(s slot) bool { return (*s.at).Op == csrc.Binary && commutes((*s.at).Text) })
	if !ok {
		return false
	}
	e := *s.at
	*s.at = csrc.Bin(e.Text, e.Kids[1], e.Kids[0])
	return true
}

// stepForm: x += 1 and x++.
func stepForm(c *change) bool {
	one := func(e *csrc.Expr) bool {
		return e.Op == csrc.Binary && (e.Text == "+=" || e.Text == "-=") && e.Kids[1].Op == csrc.Number && e.Kids[1].Text == "1"
	}
	s, ok := c.pickSlot(func(s slot) bool { return (*s.at).Op == csrc.Post || one(*s.at) })
	if !ok {
		return false
	}
	if e := *s.at; e.Op == csrc.Post {
		*s.at = csrc.Bin(e.Text[:1]+"=", e.Kids[0], csrc.Num("1"))
	} else {
		*s.at = &csrc.Expr{Op: csrc.Post, Text: strings.Repeat(e.Text[:1], 2), Kids: []*csrc.Expr{e.Kids[0]}}
	}
	return true
}

// compoundForm: x = x + y and x += y.
func compoundForm(c *change) bool {
	short := func(e *csrc.Expr) *csrc.Expr { // x += y for x = x + y, or nil
		if e.Op != csrc.Binary || e.Text != "=" {
			return nil
		}
		a, v := e.Kids[0], uncast(e.Kids[1])
		if v.Op != csrc.Binary || v.Assigns() || v.Text == "," || mirrored[v.Text] != "" || v.Text == "&&" || v.Text == "||" {
			return nil
		}
		if uncast(v.Kids[0]).Equal(a) {
			return csrc.Bin(v.Text+"=", a, v.Kids[1])
		}
		if commutes(v.Text) && uncast(v.Kids[1]).Equal(a) {
			return csrc.Bin(v.Text+"=", a, v.Kids[0])
		}
		return nil
	}
	s, ok := c.pickSlot(func(s slot) bool {
		e := *s.at
		return e.Op == csrc.Binary && e.Assigns() && e.Text != "=" || short(e) != nil
	})
	if !ok {
		return false
	}
	e := *s.at
	if n := short(e); n != nil {
		*s.at = n
		return true
	}
	*s.at = csrc.Bin("=", e.Kids[0], csrc.Bin(strings.TrimSuffix(e.Text, "="), e.Kids[0].Clone(), e.Kids[1]))
	return true
}

// regroup: a + (b - c) and a + b - c, a - b == 0 and a == b.
func regroup(c *change) bool {
	difference := func(e *csrc.Expr) bool {
		a, b := e.Kids[0], e.Kids[1]
		return (e.Text == "==" || e.Text == "!=") && a.Op == csrc.Binary && a.Text == "-" && b.Op == csrc.Number && b.Text == "0"
	}
	nested := func(e *csrc.Expr) bool {
		b := e.Kids[1]
		return (e.Text == "+" || e.Text == "-") && b.Op == csrc.Binary && (b.Text == "+" || b.Text == "-")
	}
	s, ok := c.pickSlot(func(s slot) bool { return (*s.at).Op == csrc.Binary && (difference(*s.at) || nested(*s.at)) })
	if !ok {
		return false
	}
	e := *s.at
	if a := e.Kids[0]; difference(e) {
		*s.at = csrc.Bin(e.Text, a.Kids[0], a.Kids[1])
		return true
	}
	b := e.Kids[1]
	op := b.Text
	if e.Text == "-" {
		op = map[string]string{"+": "-", "-": "+"}[op]
	}
	*s.at = csrc.Bin(op, csrc.Bin(e.Text, e.Kids[0], b.Kids[0]), b.Kids[1])
	return true
}

// shiftForm: x << 2 and x * 4.
func shiftForm(c *change) bool {
	other := func(e *csrc.Expr) *csrc.Expr {
		if e.Op != csrc.Binary || e.Text != "<<" && e.Text != "*" || e.Kids[1].Op != csrc.Number {
			return nil
		}
		n, err := strconv.ParseInt(e.Kids[1].Text, 0, 64)
		if err != nil {
			return nil
		}
		if e.Text == "<<" && n >= 0 && n < 31 {
			return csrc.Bin("*", e.Kids[0], number(int64(1)<<n))
		}
		for k := int64(1); k < 31; k++ {
			if e.Text == "*" && n == int64(1)<<k {
				return csrc.Bin("<<", e.Kids[0], number(k))
			}
		}
		return nil
	}
	s, ok := c.pickSlot(func(s slot) bool { return other(*s.at) != nil })
	if !ok {
		return false
	}
	*s.at = other(*s.at)
	return true
}

// indexForm: a[i] and *(a + i).
func indexForm(c *change) bool {
	sum := func(e *csrc.Expr) *csrc.Expr { // the sum that a pointer is, or nil
		if e.Op != csrc.Unary || e.Text != "*" {
			return nil
		}
		if k := e.Kids[0]; k.Op == csrc.Binary && k.Text == "+" && csrc.Pointer(c.typeOf(k.Kids[0])) {
			return k
		}
		return nil
	}
	s, ok := c.pickSlot(func(s slot) bool { return (*s.at).Op == csrc.Index || sum(*s.at) != nil })
	if !ok {
		return false
	}
	if e := *s.at; e.Op == csrc.Index {
		*s.at = csrc.Un("*", csrc.Bin("+", e.Kids[0], e.Kids[1]))
	} else {
		k := sum(e)
		*s.at = &csrc.Expr{Op: csrc.Index, Kids: []*csrc.Expr{k.Kids[0], k.Kids[1]}}
	}
	return true
}

// hoistFirstValue: "int v = e;" is "int v; v = e;", and the other way round for a declaration right in front.
func hoistFirstValue(c *change) bool {
	follows := func(p place) bool {
		s, n := p.stmt(), p.next()
		x, _, ok := set(n)
		return s.Kind == csrc.Decl && s.E == nil && s.Suffix == "" && ok && x == s.Label
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		return p.stmt().Kind == csrc.Decl && p.stmt().E != nil && p.stmt().Suffix == "" || follows(p)
	})
	if !ok {
		return false
	}
	s := p.stmt()
	if s.E == nil {
		_, v, _ := set(p.next())
		s.E = v
		place{p.list, p.at + 1}.replace(1)
		return true
	}
	p.insert(1, &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("=", csrc.N(s.Label), s.E)})
	s.E = nil
	return true
}

// testStored: "v = g; g -= 1; if (v - 1 ...)" tests g itself.
func testStored(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		_, v, ok := set(p.stmt())
		n := p.next()
		return ok && n != nil && n.Kind == csrc.Simple && n.E.Op == csrc.Binary && (n.E.Text == "+=" || n.E.Text == "-=") && n.E.Kids[0].Equal(v)
	})
	if !ok {
		return false
	}
	x, v, _ := set(p.stmt())
	n := p.next().E
	sum := csrc.Bin(n.Text[:1], csrc.N(x), n.Kids[1])
	hits := 0
	for _, s := range c.allSlots() {
		if (*s.at).Equal(sum) {
			*s.at = v.Clone()
			hits++
		}
	}
	if hits == 0 {
		return false
	}
	if !c.readElsewhere(x, p) {
		p.replace(1)
	}
	return true
}

// evaluatedOnce reports whether the expression of a statement is worked out once and before anything inside it.
func evaluatedOnce(s *csrc.Stmt) bool {
	return s != nil && s.E != nil && (s.Kind == csrc.Simple || s.Kind == csrc.If || s.Kind == csrc.Return || s.Kind == csrc.Switch)
}

// firstUse is the first place in the expression of p that reads e.
func firstUse(p place, e *csrc.Expr) (slot, bool) {
	for _, s := range slots(p) {
		if !s.stored && (*s.at).Equal(e) {
			return s, true
		}
	}
	return slot{}, false
}

// stepOf is the thing that "x += 1;", "x++;" or "x = x + 1;" steps, and "++" or "--".
func stepOf(s *csrc.Stmt) (*csrc.Expr, string, bool) {
	if s == nil || s.Kind != csrc.Simple {
		return nil, "", false
	}
	e := s.E
	switch {
	case e.Op == csrc.Post || e.Op == csrc.Unary && (e.Text == "++" || e.Text == "--"):
		return e.Kids[0], e.Text, true
	case e.Op != csrc.Binary:
		return nil, "", false
	case e.Text == "=":
		v := uncast(e.Kids[1])
		if v.Op != csrc.Binary || !uncast(v.Kids[0]).Equal(e.Kids[0]) {
			return nil, "", false
		}
		e = csrc.Bin(v.Text+"=", e.Kids[0], v.Kids[1])
	}
	if one := e.Kids[1]; one.Op == csrc.Number && one.Text == "1" && (e.Text == "+=" || e.Text == "-=") {
		return e.Kids[0], strings.Repeat(e.Text[:1], 2), true
	}
	return nil, "", false
}

// stepInside: "v = x; x += 1; f(v);" is "f(x++);" or "v = x++; f(v);", and "x += 1; f(x);" is "f(++x);".
func stepInside(c *change) bool {
	if c.one(3) && stepHabit(c) {
		return true
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		x, op, ok := stepOf(p.stmt())
		if !ok || op == "" {
			return false
		}
		if p.at > 0 {
			if _, v, ok := set((*p.list)[p.at-1]); ok && v.Equal(x) {
				return true
			}
		}
		if !evaluatedOnce(p.next()) {
			return false
		}
		_, ok = firstUse(place{p.list, p.at + 1}, x)
		return ok
	})
	if !ok {
		return false
	}
	x, op, _ := stepOf(p.stmt())
	if p.at > 0 {
		before := place{p.list, p.at - 1}
		if v, e, ok := set(before.stmt()); ok && e.Equal(x) {
			post := &csrc.Expr{Op: csrc.Post, Text: op, Kids: []*csrc.Expr{x.Clone()}}
			if evaluatedOnce(p.next()) && c.local(v) != nil && !c.one(3) {
				behind := place{p.list, p.at + 1}
				if s, ok := firstUse(behind, csrc.N(v)); ok {
					*s.at = post
					before.replace(2)
					return true
				}
			}
			before.stmt().E.Kids[1] = post
			p.replace(1)
			return true
		}
	}
	if !evaluatedOnce(p.next()) {
		return false
	}
	s, ok := firstUse(place{p.list, p.at + 1}, x)
	if !ok {
		return false
	}
	*s.at = csrc.Un(op, x.Clone())
	p.replace(1)
	return true
}

// assignInside: "v = e; if (v == 0)" is "if ((v = e) == 0)", and the other way round.
func assignInside(c *change) bool {
	inside := func(p place) (slot, bool) {
		if !evaluatedOnce(p.stmt()) {
			return slot{}, false
		}
		for _, s := range slots(p) {
			if e := *s.at; e != p.stmt().E && e.Op == csrc.Binary && e.Text == "=" {
				return s, true
			}
		}
		return slot{}, false
	}
	p, ok := c.pick(c.places(), func(p place) bool {
		if _, ok := inside(p); ok {
			return true
		}
		x, _, ok := set(p.stmt())
		if !ok || !evaluatedOnce(p.next()) {
			return false
		}
		_, ok = firstUse(place{p.list, p.at + 1}, csrc.N(x))
		return ok
	})
	if !ok {
		return false
	}
	if s, ok := inside(p); ok {
		e := *s.at
		*s.at = e.Kids[0].Clone()
		p.insert(0, &csrc.Stmt{Kind: csrc.Simple, E: e})
		return true
	}
	x, _, _ := set(p.stmt())
	s, _ := firstUse(place{p.list, p.at + 1}, csrc.N(x))
	*s.at = p.stmt().E
	p.replace(1)
	return true
}

// foldTail: "if (a) { f(); g(); return; } g();" is "if (a) { f(); } g();".
func foldTail(c *change) bool {
	bare := func(l []*csrc.Stmt) []*csrc.Stmt {
		if s := last(l); s != nil && s.Kind == csrc.Return && s.E == nil {
			return l[:len(l)-1]
		}
		return l
	}
	tail := func(p place) int {
		s := p.stmt()
		if s.Kind != csrc.If || len(s.Else) > 0 {
			return 0
		}
		in, behind := bare(s.Body), bare((*p.list)[p.at+1:])
		if len(behind) == 0 || len(behind) > len(in) {
			return 0
		}
		for i, b := range behind {
			if !sameStmt(b, in[len(in)-len(behind)+i]) {
				return 0
			}
		}
		return len(behind)
	}
	p, ok := c.pick(c.places(), func(p place) bool { return tail(p) > 0 })
	if !ok {
		return false
	}
	s := p.stmt()
	in := bare(s.Body)
	s.Body = append([]*csrc.Stmt(nil), in[:len(in)-tail(p)]...)
	return true
}

// arm is what one arm of an if does when it is a single return or assignment.
func arm(l []*csrc.Stmt) (string, *csrc.Expr, bool) {
	if len(l) != 1 {
		return "", nil, false
	}
	return valued(l[0])
}

func valued(s *csrc.Stmt) (string, *csrc.Expr, bool) {
	if s == nil {
		return "", nil, false
	}
	if s.Kind == csrc.Return && s.E != nil {
		return "return", s.E, true
	}
	if s.Kind == csrc.Simple && s.E.Op == csrc.Binary && s.E.Text == "=" {
		return "=" + s.E.Kids[0].String(), s.E.Kids[1], true
	}
	return "", nil, false
}

func withValue(s *csrc.Stmt, v *csrc.Expr) *csrc.Stmt {
	n := s.Clone()
	if n.Kind == csrc.Return {
		n.E = v
	} else {
		n.E.Kids[1] = v
	}
	return n
}

// conditionalValue: an if whose arms give the same thing two values becomes ?: or the condition itself, and back.
func conditionalValue(c *change) bool {
	if c.one(3) {
		p, ok := c.pick(c.places(), func(p place) bool { _, v, ok := valued(p.stmt()); return ok && v.Op == csrc.Cond })
		if ok {
			_, v, _ := valued(p.stmt())
			s := p.stmt()
			p.replace(1, &csrc.Stmt{Kind: csrc.If, E: v.Kids[0], Body: []*csrc.Stmt{withValue(s, v.Kids[1])}, Else: []*csrc.Stmt{withValue(s, v.Kids[2])}})
			return true
		}
	}
	// the three forms: both arms; a return behind the if; a value set in front of it
	shape := func(p place) (yes, no *csrc.Expr, from, n int) {
		s := p.stmt()
		if s.Kind != csrc.If {
			return nil, nil, 0, 0
		}
		to, a, ok := arm(s.Body)
		if !ok {
			return nil, nil, 0, 0
		}
		if len(s.Else) > 0 {
			if t2, b, ok := arm(s.Else); ok && t2 == to {
				return a, b, 0, 1
			}
			return nil, nil, 0, 0
		}
		if t2, b, ok := valued(p.next()); ok && t2 == to && to == "return" {
			return a, b, 0, 2
		}
		if p.at > 0 {
			if t2, b, ok := valued((*p.list)[p.at-1]); ok && t2 == to {
				return a, b, -1, 2
			}
		}
		return nil, nil, 0, 0
	}
	p, ok := c.pick(c.places(), func(p place) bool { a, _, _, _ := shape(p); return a != nil })
	if !ok {
		return false
	}
	a, b, from, n := shape(p)
	s := p.stmt()
	v := &csrc.Expr{Op: csrc.Cond, Kids: []*csrc.Expr{s.E, a, b}}
	bit := func(e *csrc.Expr) string {
		if e.Op == csrc.Number {
			return e.Text
		}
		return ""
	}
	if !c.one(3) {
		switch {
		case bit(a) == "1" && bit(b) == "0":
			v = truth(s.E, c.one(2))
		case bit(a) == "0" && bit(b) == "1":
			v = truth(not(s.E), c.one(2))
		}
	}
	first := s.Body[0]
	place{p.list, p.at + from}.replace(n, withValue(first, v))
	return true
}

func truth(e *csrc.Expr, compare bool) *csrc.Expr {
	isTruth := e.Op == csrc.Binary && mirrored[e.Text] != "" || e.Op == csrc.Unary && e.Text == "!"
	if compare && !isTruth {
		return csrc.Bin("!=", e, csrc.Num("0"))
	}
	return e
}

// copyStructure: member by member assignments from the first member on become one assignment of the structure.
func copyStructure(c *change) bool {
	part := func(s *csrc.Stmt) (to, from *csrc.Expr, ok bool) {
		if s == nil || s.Kind != csrc.Simple || s.E.Op != csrc.Binary || s.E.Text != "=" {
			return nil, nil, false
		}
		a, b := s.E.Kids[0], s.E.Kids[1]
		mem := func(e *csrc.Expr) bool { return e.Op == csrc.Arrow || e.Op == csrc.Dot }
		return a, b, mem(a) && mem(b) && a.Text == b.Text
	}
	run := func(p place) int {
		a, b, ok := part(p.stmt())
		if !ok || a.Text != "f0" {
			return 0
		}
		n := 1
		for ; p.at+n < len(*p.list); n++ {
			x, y, ok := part((*p.list)[p.at+n])
			if !ok || x.Op != a.Op || y.Op != b.Op || !x.Kids[0].Equal(a.Kids[0]) || !y.Kids[0].Equal(b.Kids[0]) {
				break
			}
		}
		return n
	}
	p, ok := c.pick(c.places(), func(p place) bool { return run(p) > 1 })
	if !ok {
		return false
	}
	a, b, _ := part(p.stmt())
	whole := func(e *csrc.Expr) *csrc.Expr {
		if e.Op == csrc.Arrow {
			return csrc.Un("*", e.Kids[0])
		}
		return e.Kids[0]
	}
	p.replace(run(p), &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("=", whole(a), whole(b))})
	return true
}

// useConstant: a variable that is known to be 0 is written as 0, or the other way round.
func useConstant(c *change) bool {
	s, ok := c.pickSlot(func(s slot) bool {
		e := *s.at
		return !s.stored && s.in.stmt().Kind != csrc.Case && (e.Op == csrc.Name && c.local(e.Text) != nil || e.Op == csrc.Number && e.Text == "0")
	})
	if !ok {
		return false
	}
	if (*s.at).Op == csrc.Name {
		*s.at = csrc.Num("0")
		return true
	}
	var ls []string
	for _, p := range c.places() {
		if d := p.stmt(); d.Kind == csrc.Decl && d.Suffix == "" {
			ls = append(ls, d.Label)
		}
	}
	if len(ls) == 0 {
		return false
	}
	*s.at = csrc.N(ls[c.r.Intn(len(ls))])
	return true
}

func dropStatement(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool { return p.stmt().Kind == csrc.Simple })
	if !ok {
		return false
	}
	p.replace(1)
	return true
}

// emptyBranch: an if whose first arm is empty is turned round, one that does nothing goes, and so does a goto to the
// statement behind it.
func emptyBranch(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		s, n := p.stmt(), p.next()
		return s.Kind == csrc.If && len(s.Body) == 0 || s.Kind == csrc.Goto && n != nil && n.Kind == csrc.Label && n.Label == s.Label
	})
	if !ok {
		return false
	}
	if s := p.stmt(); s.Kind == csrc.If && len(s.Else) > 0 {
		s.E, s.Body, s.Else = not(s.E), s.Else, nil
		return true
	}
	p.replace(1)
	return true
}

// inField gives a 16-bit local a structure around it. Visual C++ keeps a plain short in the whole register and steps that; the field
// of a small structure, such as an iterator's, it steps as 16 bits.
func inField(c *change) bool {
	var names []string
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Decl && s.Suffix == "" && boxes[s.Type] != "" {
			names = append(names, s.Label)
		}
	}
	if len(names) == 0 {
		return false
	}
	c.box(names[c.r.Intn(len(names))])
	return true
}

var boxes = map[string]string{"short": "Short", "unsigned short": "UShort"}

// Boxed returns a copy of a source with every 16-bit local as a field, or nil when it has none.
func Boxed(f *csrc.File) *csrc.File {
	c := &change{f: f.Clone()}
	n := 0
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Decl && s.Suffix == "" && boxes[s.Type] != "" {
			c.box(s.Label)
			n++
		}
	}
	if n == 0 {
		return nil
	}
	return c.f
}

func (c *change) box(name string) {
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.Decl || s.Label != name {
			continue
		}
		ty := boxes[s.Type]
		if s.E != nil {
			p.insert(1, assign(name, s.E))
			s.E = nil
		}
		have := false
		for _, it := range c.f.Items {
			have = have || it.Kind == csrc.Struct && it.Head == "struct "+ty
		}
		if !have {
			c.f.Items = append([]*csrc.Item{{Kind: csrc.Struct, Head: "struct " + ty, Members: []csrc.Var{{Type: s.Type, Name: "i"}}}}, c.f.Items...)
		}
		s.Type = ty
		break
	}
	for _, s := range c.allSlots() {
		if e := *s.at; e.Op == csrc.Name && e.Text == name {
			*s.at = &csrc.Expr{Op: csrc.Dot, Text: "i", Kids: []*csrc.Expr{csrc.N(name)}}
		}
	}
}

// splitMask: "x & 0x300" where only its truth counts is "(x & 0x100) || (x & 0x200)": two flags that are asked for together, which the
// compiler tests at once but does not make a number of.
func splitMask(c *change) bool {
	bits := func(e *csrc.Expr) (uint64, bool) {
		if e.Op == csrc.Binary && e.Text == "!=" && e.Kids[1].Op == csrc.Number && e.Kids[1].Text == "0" {
			e = e.Kids[0]
		}
		if e.Op != csrc.Binary || e.Text != "&" || e.Kids[1].Op != csrc.Number {
			return 0, false
		}
		k, err := strconv.ParseUint(e.Kids[1].Text, 0, 32)
		return k, err == nil && k&(k-1) != 0 && mathbits.OnesCount64(k) <= 4
	}
	var tests []**csrc.Expr
	var walk func(at **csrc.Expr)
	walk = func(at **csrc.Expr) {
		e := *at
		switch {
		case e == nil:
		case e.Op == csrc.Unary && e.Text == "!":
			walk(&e.Kids[0])
		case e.Op == csrc.Binary && (e.Text == "&&" || e.Text == "||"):
			walk(&e.Kids[0])
			walk(&e.Kids[1])
		default:
			if _, ok := bits(e); ok {
				tests = append(tests, at)
			}
		}
	}
	for _, p := range c.places() {
		switch s := p.stmt(); s.Kind {
		case csrc.If, csrc.While, csrc.DoWhile, csrc.For:
			walk(&s.E)
		}
	}
	if len(tests) == 0 {
		return false
	}
	at := tests[c.r.Intn(len(tests))]
	e := *at
	k, _ := bits(e)
	if e.Text == "!=" {
		e = e.Kids[0]
	}
	var all *csrc.Expr
	for ; k != 0; k &= k - 1 {
		one := csrc.Bin("&", e.Kids[0].Clone(), csrc.Num("0x"+strconv.FormatUint(k&-k, 16)))
		if all == nil {
			all = one
		} else {
			all = csrc.Bin("||", all, one)
		}
	}
	*at = all
	return true
}

// moveGlobal declares a global at another place among the globals: the Microsoft compilers take the operand of the one
// declared first, so the order decides which value of a commutative expression is loaded.
func moveGlobal(c *change) bool {
	var at []int
	for i, it := range c.f.Items {
		if it.Kind == csrc.Global || it.Kind == csrc.Raw && strings.HasPrefix(it.Text, "extern ") && !strings.Contains(it.Text, "(") {
			at = append(at, i)
		}
	}
	if len(at) < 2 {
		return false
	}
	from, to := c.r.Intn(len(at)), c.r.Intn(len(at)-1)
	if to >= from {
		to++
	}
	held := make([]*csrc.Item, len(at))
	for i, n := range at {
		held[i] = c.f.Items[n]
	}
	moved := held[from]
	held = append(held[:from], held[from+1:]...)
	held = append(held[:to], append([]*csrc.Item{moved}, held[to:]...)...)
	for i, n := range at {
		c.f.Items[n] = held[i]
	}
	return true
}
