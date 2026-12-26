package permute

import "reddington/internal/csrc"

// An optimising compiler turns every loop over: the test is made once in front and then at the end, the first round's load is
// made in front too, and what the next round needs is loaded at the end of this one. Loops returns a copy of a source with
// those loops the way they are written, on top of what Habits does.
func Loops(f *csrc.File) *csrc.File {
	c := &change{f: f.Clone()}
	for _, p := range c.places() { // "x -= 1" as "x = x - 1", the form that the habits look for
		if e := p.stmt().E; p.stmt().Kind == csrc.Simple && e.Op == csrc.Binary && (e.Text == "+=" || e.Text == "-=") && e.Kids[0].Op == csrc.Name && e.Kids[1].Op == csrc.Number {
			p.stmt().E = csrc.Bin("=", e.Kids[0], csrc.Bin(e.Text[:1], e.Kids[0].Clone(), e.Kids[1]))
		}
	}
	for round := 0; round < 200 && valueHabit(c); round++ {
		tidy(c.f)
	}
	for round := 0; round < 200 && (takeHabit(c) || storeHabit(c) || labelHabit(c) || walkHabit(c) || handHabit(c) || unpeelHabit(c) || enteredHabit(c) || rotateHabit(c) || guardHabit(c) || countHabit(c) || loopHabit(c) || stepHabit(c)); round++ {
		tidy(c.f)
	}
	c.f.Convert()
	return c.f
}

// with is a copy of e that has v wherever e names x.
func with(e *csrc.Expr, x string, v *csrc.Expr) *csrc.Expr {
	if e == nil {
		return nil
	}
	if e.Op == csrc.Name && e.Text == x {
		return v.Clone()
	}
	n := &csrc.Expr{Op: e.Op, Text: e.Text}
	for _, k := range e.Kids {
		n.Kids = append(n.Kids, with(k, x, v))
	}
	return n
}

// asTest is the text of a condition in one form: "!x" as "x == 0" and "x" as "x != 0", without casts.
func asTest(e *csrc.Expr) string {
	var bare func(e *csrc.Expr) *csrc.Expr
	bare = func(e *csrc.Expr) *csrc.Expr {
		e = uncast(e)
		n := &csrc.Expr{Op: e.Op, Text: e.Text}
		for _, k := range e.Kids {
			n.Kids = append(n.Kids, bare(k))
		}
		return n
	}
	e = bare(e)
	switch {
	case e.Op == csrc.Unary && e.Text == "!" && (e.Kids[0].Op != csrc.Binary || mirrored[e.Kids[0].Text] == ""):
		return csrc.Bin("==", e.Kids[0], csrc.Num("0")).String()
	case e.Op == csrc.Binary && (mirrored[e.Text] != "" || e.Text == "==" || e.Text == "!=" || e.Text == "&&" || e.Text == "||") || e.Op == csrc.Unary && e.Text == "!":
		return e.String()
	}
	return csrc.Bin("!=", e, csrc.Num("0")).String()
}

// reads counts where the function reads or writes x.
func (c *change) mentions(x string) int {
	n := 0
	for _, s := range c.allSlots() {
		if e := *s.at; e.Op == csrc.Name && e.Text == x {
			n++
		}
	}
	return n
}

func endless(s *csrc.Stmt) bool {
	return s.Kind == csrc.For && s.E == nil && s.Init == nil && s.Step == nil
}

// walkHabit: "for (;;) { t = p->next; if (t == x) break; ...; p = t; }" is "while (p->next != x) { ...; p = p->next; }".
func walkHabit(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		if !endless(s) || len(s.Body) < 3 {
			continue
		}
		b := s.Body
		t, v, ok := set(b[0])
		out := breaks(b[1])
		x, from, ok2 := set(last(b))
		if !ok || !ok2 || out == nil || c.local(t) == nil || t == x || !uses(v, x) || !uses(out, t) {
			continue
		}
		if u := uncast(from); u.Op != csrc.Name || u.Text != t {
			continue
		}
		if c.mentions(t) != 2+len(find(out, t)) { // it lives for this alone
			continue
		}
		b[1].E = with(out, t, v)
		last(b).E = csrc.Bin("=", csrc.N(x), with(from, t, v))
		s.Body = b[1:]
		return true
	}
	return false
}

func find(e *csrc.Expr, x string) []*csrc.Expr {
	if e == nil {
		return nil
	}
	var out []*csrc.Expr
	if e.Op == csrc.Name && e.Text == x {
		out = append(out, e)
	}
	for _, k := range e.Kids {
		out = append(out, find(k, x)...)
	}
	return out
}

// unpeelHabit takes away the first round that the compiler made in front of a loop that only walks:
// "t = w->next; if (t == x) p = w; else { p = t; while (p->next != x) p = p->next; }" is "p = w; while (p->next != x) p = p->next;".
func unpeelHabit(c *change) bool {
	walks := func(l *csrc.Stmt) (string, *csrc.Expr, bool) { // the variable and what the next round makes of it
		if l == nil || l.Kind != csrc.While || len(l.Body) != 1 {
			return "", nil, false
		}
		x, v, ok := set(l.Body[0])
		return x, v, ok && uses(v, x) && uses(l.E, x)
	}
	for _, p := range c.places() {
		t, first, ok := set(p.stmt())
		q := p.next()
		if !ok || q == nil || q.Kind != csrc.If || c.local(t) == nil {
			continue
		}
		l := *p.list
		var other, way []*csrc.Stmt // what is done when the first round finds the end, and the loop
		stop, n := q.E, 2
		switch {
		case len(q.Else) == 0 && len(q.Body) == 2 && q.Body[1].Kind == csrc.Goto: // ... goto L; } loop; L:
			other = q.Body[:1]
			for i := p.at + 2; i < len(l) && i < p.at+4; i++ {
				if l[i].Kind == csrc.While && i+1 < len(l) && l[i+1].Kind == csrc.Label && l[i+1].Label == q.Body[1].Label {
					way, n = l[p.at+2:i+1], i+1-p.at
				}
			}
		case len(q.Else) == 1 && len(q.Body) > 0 && last(q.Body).Kind == csrc.While:
			other, way, stop = q.Else, q.Body, not(q.E)
		case len(q.Body) == 1 && len(q.Else) > 0 && last(q.Else).Kind == csrc.While:
			other, way = q.Body, q.Else
		case len(q.Else) == 0 && len(q.Body) > 0 && last(q.Body).Kind == csrc.While: // p was w before
			way, stop = q.Body, not(q.E)
		}
		if len(way) == 0 || len(way) > 2 {
			continue
		}
		loop := last(way)
		x, step, ok := walks(loop)
		if !ok {
			continue
		}
		if len(way) == 2 { // p = t;
			if y, v, ok := set(way[0]); !ok || y != x || uncast(v).Op != csrc.Name || uncast(v).Text != t {
				continue
			}
		} else if t != x {
			continue
		}
		w := csrc.N(x)
		if other != nil {
			y, v, ok := set(other[0])
			if !ok || y != x {
				continue
			}
			w = v
		} else if t == x {
			continue
		}
		if uncast(with(step, x, w)).String() != uncast(first).String() || asTest(with(stop, t, first)) != asTest(not(with(loop.E, x, w))) {
			if uncast(with(step, x, uncast(w))).String() != uncast(first).String() || asTest(with(stop, t, first)) != asTest(not(with(loop.E, x, uncast(w)))) {
				continue
			}
		}
		if other == nil {
			p.replace(n, loop)
		} else {
			p.replace(n, assign(x, w), loop)
		}
		return true
	}
	return false
}

// rotateHabit: "s; for (;;) { ...; if (x) break; s; }" is "for (;;) { s; ...; if (x) break; }".
func rotateHabit(c *change) bool {
	for _, p := range c.places() {
		s, l := p.stmt(), p.next()
		if s.Kind != csrc.Simple || l == nil || !endless(l) || len(l.Body) < 3 {
			continue
		}
		b := l.Body
		if !sameStmt(last(b), s) || breaks(b[len(b)-2]) == nil {
			continue
		}
		l.Body = append([]*csrc.Stmt{s}, b[:len(b)-1]...)
		p.replace(1)
		return true
	}
	return false
}

// enteredHabit: "if (x) { s; goto L; } return; L: ...; if (x) { s; goto L; } return;" is "while (x) { s; ... } return;".
func enteredHabit(c *change) bool {
	for _, p := range c.places() {
		l := *p.list
		if p.at+3 >= len(l) || l[p.at].Kind != csrc.If || len(l[p.at].Else) > 0 || l[p.at+1].Kind != csrc.Return || l[p.at+2].Kind != csrc.Label {
			continue
		}
		in, out, label := l[p.at], l[p.at+1], l[p.at+2].Label
		if len(in.Body) == 0 || last(in.Body).Kind != csrc.Goto || last(in.Body).Label != label {
			continue
		}
		for i := p.at + 3; i < len(l); i++ {
			if !sameStmt(l[i], in) {
				continue
			}
			ends := i+1 < len(l) && sameStmt(l[i+1], out) || i+1 == len(l) && out.E == nil && p.list == &c.f.Func.Body
			n := 0
			for _, q := range c.places() {
				if t := q.stmt(); t.Kind == csrc.Goto && t.Label == label {
					n++
				}
			}
			if !ends || n != 2 {
				break
			}
			body := append(append([]*csrc.Stmt(nil), in.Body[:len(in.Body)-1]...), l[p.at+3:i]...)
			p.replace(i+1-p.at, &csrc.Stmt{Kind: csrc.While, E: in.E, Body: body})
			return true
		}
	}
	return false
}

// follows says whether what is behind n statements at p is where out, a goto or a return, leads.
func (c *change) follows(p place, n int, out *csrc.Stmt) bool {
	list, at := p.list, p.at+n
	for depth := 0; depth < 50; depth++ {
		l := *list
		for ; at < len(l) && l[at].Kind == csrc.Label; at++ {
			if out.Kind == csrc.Goto && l[at].Label == out.Label {
				return true
			}
		}
		if at < len(l) {
			return out.Kind == csrc.Return && sameStmt(l[at], out)
		}
		if list == &c.f.Func.Body {
			return out.Kind == csrc.Return && out.E == nil
		}
		up := false
		for _, q := range c.places() {
			if s := q.stmt(); s.Kind == csrc.If && (&s.Body == list || &s.Else == list) {
				list, at, up = q.list, q.at+1, true
				break
			}
		}
		if !up {
			return false
		}
	}
	return false
}

// sameTest says whether two conditions are one, whichever side their constant is on.
func sameTest(a, b *csrc.Expr) bool {
	turn := func(e *csrc.Expr) *csrc.Expr {
		if e.Op == csrc.Binary && mirrored[e.Text] != "" && uncast(e.Kids[0]).Op == csrc.Number {
			return csrc.Bin(mirrored[e.Text], e.Kids[1], e.Kids[0])
		}
		return e
	}
	return asTest(turn(a)) == asTest(turn(b))
}

// guardHabit takes the test in front of a loop back into the loop: "if (n <= 0) goto L; for (;;) { ...; n = n - 1; if (n == 0) break;
// p = p + 4; } L:" is "for (; n > 0; n = n - 1, p = p + 4) { ... }", and "if (n > 0) { i = 0; for (;;) { ...; i = i + 1; if (i >= n) break; } }"
// is "for (i = 0; i < n; i = i + 1) { ... }".
func guardHabit(c *change) bool {
	for _, p := range c.places() {
		g := p.stmt()
		if g.Kind != csrc.If || len(g.Else) > 0 || len(g.Body) == 0 {
			continue
		}
		var inner place // where the loop is
		first, enter := 0, g.E
		switch {
		case endless(last(g.Body)):
			inner = place{&g.Body, len(g.Body) - 1}
		case len(g.Body) == 1 && (g.Body[0].Kind == csrc.Goto || g.Body[0].Kind == csrc.Return):
			enter, first = not(g.E), p.at+1
			i := first
			for l := *p.list; i < len(l) && l[i].Kind == csrc.Simple; i++ {
				continue
			}
			if i >= len(*p.list) || !endless((*p.list)[i]) || !c.follows(place{p.list, i}, 1, g.Body[0]) {
				continue
			}
			inner = place{p.list, i}
		default:
			continue
		}
		b, at, jumps := inner.stmt().Body, -1, false
		for i := len(b) - 1; i > 0; i-- {
			if breaks(b[i]) != nil {
				at = i
				break
			}
			if b[i].Kind != csrc.Simple {
				break
			}
		}
		if at < 1 {
			continue
		}
		for _, q := range c.places() {
			jumps = jumps || q.stmt().Kind == csrc.Continue
		}
		if jumps {
			continue
		}
		x, v, ok := set(b[at-1])
		stay := not(b[at].E)
		counts := ok && uses(stay, x) && v.Op == csrc.Binary && (v.Text == "+" || v.Text == "-") && uncast(v.Kids[0]).Op == csrc.Name && uncast(v.Kids[0]).Text == x
		if !counts && at+1 < len(b) {
			continue
		}
		// what is set between the test and the loop, and in front of the test
		inits := append([]*csrc.Stmt(nil), (*inner.list)[first:inner.at]...)
		var init *csrc.Expr
		plain := true
		for _, s := range inits {
			y, w, is := set(s)
			if !is || c.local(y) == nil || uncast(w).Op != csrc.Number && uncast(w).Op != csrc.Name || uses(enter, y) {
				plain = false
			}
			if counts && is && y == x {
				init = s.E
			}
		}
		if !plain {
			continue
		}
		at0 := -1
		start := csrc.N(x)
		if init != nil {
			start = init.Kids[1]
		} else if counts {
			for i := p.at - 1; i >= 0 && (*p.list)[i].Kind == csrc.Simple; i-- {
				if y, w, is := set((*p.list)[i]); is && y == x {
					if uncast(w).Op == csrc.Number {
						start, init, at0 = w, (*p.list)[i].E, i
					}
					break
				}
			}
		}
		test := stay
		switch {
		case sameTest(enter, with(stay, x, start)), at0 >= 0 && sameTest(enter, stay):
		case counts && v.Text == "-" && asTest(stay) == asTest(csrc.Bin("!=", csrc.N(x), csrc.Num("0"))) && sameTest(enter, csrc.Bin(">", start, csrc.Num("0"))):
			test = csrc.Bin(">", csrc.N(x), csrc.Num("0"))
		default:
			continue
		}
		loop := &csrc.Stmt{Kind: csrc.While, E: test, Body: b[:at]}
		if counts {
			step := b[at-1].E
			for _, t := range b[at+1:] {
				step = csrc.Bin(",", step, t.E)
			}
			loop = &csrc.Stmt{Kind: csrc.For, Init: init, E: test, Step: step, Body: b[:at-1]}
		}
		var out []*csrc.Stmt
		for _, s := range inits {
			if !counts || s.E != init {
				out = append(out, s)
			}
		}
		n := 1
		if first > 0 {
			n = inner.at + 1 - p.at
		}
		p.replace(n, append(out, loop)...)
		if at0 >= 0 {
			place{p.list, at0}.replace(1)
		}
		return true
	}
	return false
}

// countHabit: "i = 0; for (;;) { ...; i = i + 1; if (i >= 6) break; p = p + 1; }" is "for (i = 0; i < 6; i = i + 1, p = p + 1) { ... }".
func countHabit(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		if !endless(s) {
			continue
		}
		b, at := s.Body, -1
		for i := len(b) - 1; i > 0; i-- {
			if breaks(b[i]) != nil {
				at = i
				break
			}
			if b[i].Kind != csrc.Simple {
				break
			}
		}
		if at < 2 {
			continue
		}
		x, v, ok := set(b[at-1])
		if !ok || !uses(v, x) || !uses(b[at].E, x) || v.Op != csrc.Binary || v.Text != "+" && v.Text != "-" || v.Kids[1].Op != csrc.Number {
			continue
		}
		start := -1
		for i := p.at - 1; i >= 0 && (*p.list)[i].Kind == csrc.Simple; i-- {
			if y, w, ok := set((*p.list)[i]); ok && y == x {
				if w.Op == csrc.Number {
					start = i
				}
				break
			}
		}
		jumps := false
		for _, t := range b[:at-1] {
			jumps = jumps || t.Kind == csrc.Continue
		}
		if start < 0 || jumps {
			continue
		}
		step := b[at-1].E
		for _, t := range b[at+1:] {
			step = csrc.Bin(",", step, t.E)
		}
		f := &csrc.Stmt{Kind: csrc.For, Init: (*p.list)[start].E, E: not(b[at].E), Step: step, Body: b[:at-1]}
		p.replace(1, f)
		place{p.list, start}.replace(1)
		return true
	}
	return false
}

// Keeping returns a copy of a source whose walks keep what they load: "while ((n = p->next) != x) p = n;" for
// "while (p->next != x) p = p->next;", or nil when there are none. The compiler loads through another register then, so both are
// worth a try.
func Keeping(f *csrc.File) *csrc.File {
	c := &change{f: f.Clone()}
	n := 0
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.While || len(s.Body) == 0 {
			continue
		}
		x, v, ok := set(last(s.Body))
		if !ok || c.local(x) == nil && c.param(x) == nil || !uses(v, x) || v.Op == csrc.Name || v.Op == csrc.Binary {
			continue
		}
		var at **csrc.Expr
		var walk func(e **csrc.Expr)
		walk = func(e **csrc.Expr) {
			if at == nil && uncast(*e).Equal(uncast(v)) {
				at = e
				return
			}
			for i := range (*e).Kids {
				walk(&(*e).Kids[i])
			}
		}
		walk(&s.E)
		if at == nil {
			continue
		}
		name := c.fresh()
		c.declare(c.typeOf(csrc.N(x)), name)
		*at = csrc.Bin("=", csrc.N(name), v)
		last(s.Body).E = csrc.Bin("=", csrc.N(x), csrc.N(name))
		n++
	}
	if n == 0 {
		return nil
	}
	c.f.Convert()
	return c.f
}

// takeHabit: "v = g; g = v + 8; if (g > end)" is "v = g; g = g + 8; if (v + 8 > end)". That is how memory is taken from a block: the
// place is stepped by itself, and the end is compared with what was taken.
func takeHabit(c *change) bool {
	for _, p := range c.places() {
		x, g, ok := set(p.stmt())
		if !ok || c.local(x) == nil || g.Op != csrc.Name && g.Op != csrc.Arrow || g.Op == csrc.Name && (c.local(g.Text) != nil || c.param(g.Text) != nil) || uses(g, x) {
			continue
		}
		step := p.next()
		if step == nil || step.Kind != csrc.Simple || step.E.Op != csrc.Binary || step.E.Text != "=" || !step.E.Kids[0].Equal(g) {
			continue
		}
		sum := uncast(step.E.Kids[1])
		if sum.Op != csrc.Binary || sum.Text != "+" || uncast(sum.Kids[0]).Op != csrc.Name || uncast(sum.Kids[0]).Text != x || uses(sum.Kids[1], x) {
			continue
		}
		taken := sum.Clone()
		if sum.Kids[0].Op != csrc.Cast && csrc.Pointer(c.typeOf(sum.Kids[0])) {
			taken = &csrc.Expr{Op: csrc.Cast, Text: "int", Kids: []*csrc.Expr{taken}}
		}
		if q := (place{p.list, p.at + 1}).next(); q != nil && q.Kind == csrc.If && q.E.Op == csrc.Binary && mirrored[q.E.Text] != "" {
			for i, k := range q.E.Kids {
				if !uncast(k).Equal(g) {
					continue
				}
				if k.Op == csrc.Cast && k.Text == "unsigned int" {
					q.E.Kids[i] = &csrc.Expr{Op: csrc.Cast, Text: k.Text, Kids: []*csrc.Expr{taken}}
				} else {
					q.E.Kids[i] = taken
				}
				break
			}
		}
		if n := uncast(sum.Kids[0]); n.Text == x {
			*n = *g.Clone()
		}
		return true
	}
	return false
}

// loose reports whether l has a break or a continue that belongs to a loop around it.
func loose(l []*csrc.Stmt) bool {
	for _, s := range l {
		switch s.Kind {
		case csrc.Break, csrc.Continue:
			return true
		case csrc.While, csrc.For, csrc.DoWhile, csrc.Switch:
			continue
		}
		if loose(s.Body) || loose(s.Else) {
			return true
		}
	}
	return false
}

// labelHabit: "L: s; if (x) { t; goto L; }" is "for (;;) { s; if (!x) break; t; }", also inside another loop.
func labelHabit(c *change) bool {
	for _, p := range c.places() {
		s, l := p.stmt(), *p.list
		if s.Kind != csrc.Label || c.jumpsTo(s.Label) != 1 {
			continue
		}
		for i := p.at + 1; i < len(l); i++ {
			t := l[i]
			if t.Kind == csrc.Label && c.jumpsTo(t.Label) > jumpsIn(l[p.at:i+1], t.Label) {
				break // something else jumps into the loop
			}
			if t.Kind != csrc.If || len(t.Else) > 0 || last(t.Body) == nil || last(t.Body).Kind != csrc.Goto || last(t.Body).Label != s.Label {
				continue
			}
			if loose(l[p.at : i+1]) {
				break
			}
			body := append([]*csrc.Stmt(nil), l[p.at+1:i]...)
			body = append(body, &csrc.Stmt{Kind: csrc.If, E: not(t.E), Body: []*csrc.Stmt{{Kind: csrc.Break}}})
			body = append(body, t.Body[:len(t.Body)-1]...)
			p.replace(i+1-p.at, &csrc.Stmt{Kind: csrc.For, Body: body})
			return true
		}
	}
	return false
}

// handHabit: "for (;;) { t = p->next; ...; if (!t) break; p = t; }" is "for (;;) { t = p->next; ...; p = t; if (!p) break; }" when
// nothing behind the loop reads either.
func handHabit(c *change) bool {
	places := c.places()
	for k, p := range places {
		s := p.stmt()
		if !endless(s) || len(s.Body) < 3 {
			continue
		}
		b := s.Body
		n := len(b)
		x, v, ok := set(b[n-1])
		e := breaks(b[n-2])
		if !ok || e == nil || v.Op != csrc.Name || v.Text == x || !uses(e, v.Text) || uses(e, x) || c.local(v.Text) == nil {
			continue
		}
		inside, read := map[*csrc.Stmt]bool{}, false
		var mark func(l []*csrc.Stmt)
		mark = func(l []*csrc.Stmt) {
			for _, t := range l {
				inside[t] = true
				mark(t.Body)
				mark(t.Else)
			}
		}
		mark(b)
		for _, q := range places[k+1:] {
			t := q.stmt()
			for _, e := range []*csrc.Expr{t.E, t.Init, t.Step} {
				read = read || !inside[t] && e != nil && (uses(e, x) || uses(e, v.Text))
			}
		}
		if read {
			continue
		}
		s.Body = append(append([]*csrc.Stmt(nil), b[:n-2]...), b[n-1], &csrc.Stmt{Kind: csrc.If, E: with(e, v.Text, csrc.N(x)), Body: []*csrc.Stmt{{Kind: csrc.Break}}})
		return true
	}
	return false
}
