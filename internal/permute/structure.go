package permute

import (
	"math/rand"

	"reddington/internal/csrc"
)

// Structure returns a copy of a source made of labels and gotos with the ifs and loops that its gotos spell out. It does
// what can be done without a choice, and leaves the rest to the search.
func Structure(f *csrc.File) *csrc.File {
	return structure(f, gotoToBreak, bringHome, eitherHabit, dropNeedless, gotoToIf, changeLoopFromLabel, copyShortTail)
}

// OneWayOut is Structure without copies of a return that several gotos lead to. The compiler copies a short way out itself, so
// where the machine code shares one the source had no return there.
func OneWayOut(f *csrc.File) *csrc.File {
	return structure(f, gotoToBreak, bringHome, eitherHabit, dropNeedless, gotoToIf, gotoToElse, changeLoopFromLabel)
}

// InOrder is Structure with the ways of a choice left in the order the machine code has them: the code that a branch jumps
// over is the body of the if, and what it jumps to is the else. Some compilers write an if in just that order.
func InOrder(f *csrc.File) *csrc.File {
	return structure(f, gotoToBreak, dropNeedless, gotoToIf, gotoToElse, changeLoopFromLabel)
}

// goesOnTo is the labels that stand right behind the end of a list, of the arms of ifs that end where their list ends.
func (c *change) goesOnTo(list *[]*csrc.Stmt) map[string]bool {
	out := map[string]bool{}
	for {
		var in *place
		for _, p := range c.places() {
			if s := p.stmt(); s.Kind == csrc.If && (&s.Body == list || &s.Else == list) {
				in = &place{p.list, p.at}
			}
		}
		if in == nil {
			return out
		}
		at := in.at + 1
		for ; at < len(*in.list) && (*in.list)[at].Kind == csrc.Label; at++ {
			out[(*in.list)[at].Label] = true
		}
		if at < len(*in.list) {
			return out
		}
		list = in.list
	}
}

// gotoToElse: "if (a) { x; goto L; } y; L:" is "if (a) { x; } else { y; } L:".
func gotoToElse(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.If || len(s.Else) > 0 || len(s.Body) < 2 || last(s.Body).Kind != csrc.Goto {
			continue
		}
		l := *p.list
		for i := p.at + 2; i < len(l); i++ {
			if l[i].Kind == csrc.Case {
				break
			}
			if l[i].Kind != csrc.Label || l[i].Label != last(s.Body).Label {
				continue
			}
			s.Body = s.Body[:len(s.Body)-1]
			s.Else = append([]*csrc.Stmt(nil), l[p.at+1:i]...)
			place{p.list, p.at + 1}.replace(i - p.at - 1)
			return true
		}
		if n := len(l) - p.at - 1; n > 0 && c.goesOnTo(p.list)[last(s.Body).Label] {
			s.Body = s.Body[:len(s.Body)-1]
			s.Else = append([]*csrc.Stmt(nil), l[p.at+1:]...)
			place{p.list, p.at + 1}.replace(n)
			return true
		}
	}
	return false
}

// gotoToBreak: a goto in a switch or a loop to what stands right behind it is a "break". One in a switch or loop inside
// that one stays: its "break" would only leave the inner one.
func gotoToBreak(c *change) bool {
	for _, p := range c.places() {
		s, l := p.stmt(), *p.list
		if s.Kind != csrc.Switch && s.Kind != csrc.While && s.Kind != csrc.For && s.Kind != csrc.DoWhile {
			continue
		}
		behind := map[string]bool{}
		for i := p.at + 1; i < len(l) && l[i].Kind == csrc.Label; i++ {
			behind[l[i].Label] = true
		}
		if len(behind) > 0 && breaksFor(s.Body, behind) {
			return true
		}
	}
	return false
}

// breaksFor makes "break" of the gotos in l to any of the labels, and reports whether there was one.
func breaksFor(l []*csrc.Stmt, labels map[string]bool) bool {
	found := false
	for i, s := range l {
		switch s.Kind {
		case csrc.Goto:
			if labels[s.Label] {
				l[i], found = &csrc.Stmt{Kind: csrc.Break}, true
			}
		case csrc.Switch, csrc.While, csrc.For, csrc.DoWhile:
		default:
			found = breaksFor(s.Body, labels) || found
			found = breaksFor(s.Else, labels) || found
		}
	}
	return found
}

func structure(f *csrc.File, ways ...func(*change) bool) *csrc.File {
	best := f.Clone()
	tidy(best)
	for round := 0; round < 200; round++ {
		before := gotos(best)
		if before == 0 {
			break
		}
		next := (*csrc.File)(nil)
		for _, w := range ways {
			for try := int64(0); try < 6; try++ {
				c := &change{f: best.Clone(), r: rand.New(rand.NewSource(try))} //nolint:gosec // G404: it has to repeat
				if !w(c) {
					break
				}
				tidy(c.f)
				if gotos(c.f) < before {
					next = c.f
					break
				}
			}
			if next != nil {
				break
			}
		}
		if next == nil {
			break
		}
		best = next
	}
	c := &change{f: best, r: rand.New(rand.NewSource(1))} //nolint:gosec // G404: it has to repeat
	if mergeCopies(c) {
		tidy(best)
	}
	return best
}

// Habits returns a copy of a source with what most C programmers write in place of what a reader of machine code writes: a do
// or a while instead of an endless loop with a break, and x++ where the value of x was put aside for one use. The search
// makes these changes too; it kept making them.
func Habits(f *csrc.File) *csrc.File {
	c := &change{f: f.Clone()}
	for round := 0; round < 100 && (loopHabit(c) || stepHabit(c)); round++ {
		tidy(c.f)
	}
	return c.f
}

// breaks is the condition of "if (x) break;", or nil.
func breaks(s *csrc.Stmt) *csrc.Expr {
	if s != nil && s.Kind == csrc.If && len(s.Else) == 0 && len(s.Body) == 1 && s.Body[0].Kind == csrc.Break {
		return s.E
	}
	return nil
}

func loopHabit(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		switch s.Kind {
		case csrc.For:
			if s.E != nil || s.Init != nil || s.Step != nil || len(s.Body) < 2 {
				continue
			}
			if e := breaks(last(s.Body)); e != nil {
				p.replace(1, &csrc.Stmt{Kind: csrc.DoWhile, E: not(e), Body: s.Body[:len(s.Body)-1]})
				return true
			}
			if e := breaks(s.Body[0]); e != nil {
				p.replace(1, &csrc.Stmt{Kind: csrc.While, E: not(e), Body: s.Body[1:]})
				return true
			}
		case csrc.If: // "if (x) { do ... while (x); }", with or without something in front of the loop
			if n := len(s.Body); len(s.Else) == 0 && n == 1 && s.Body[0].Kind == csrc.DoWhile && s.Body[0].E.Equal(s.E) {
				p.replace(1, &csrc.Stmt{Kind: csrc.While, E: s.E, Body: s.Body[0].Body})
				return true
			}
			if n := p.next(); n != nil && n.Kind == csrc.DoWhile && len(s.Else) == 0 && len(s.Body) == 1 && s.Body[0].Kind == csrc.Return && not(s.E).Equal(n.E) {
				// "if (!x) return a; do ... while (x); return a;"
				if q := (place{p.list, p.at + 1}).next(); q != nil && sameStmt(q, s.Body[0]) {
					p.replace(2, &csrc.Stmt{Kind: csrc.While, E: n.E, Body: n.Body})
					return true
				}
			}
		}
	}
	return false
}

// steps sees "v = x;" and behind it "x += 1;", "x = v + 1;" or "w = v + 1; x = w;": x++ with its old value in v. It gives x, the
// operator, v, w or "", and how many statements they are.
func steps(p place) (x *csrc.Expr, op, v, w string, n int, ok bool) {
	v, x, ok = set(p.stmt())
	if !ok || x.Op == csrc.Number {
		return nil, "", "", "", 0, false
	}
	one := func(e *csrc.Expr) string { // v + 1
		if e = uncast(e); e.Op == csrc.Binary && (e.Text == "+" || e.Text == "-") && uncast(e.Kids[0]).Equal(csrc.N(v)) && e.Kids[1].Op == csrc.Number && e.Kids[1].Text == "1" {
			return e.Text + e.Text
		}
		return ""
	}
	s := p.next()
	if s == nil || s.Kind != csrc.Simple {
		return nil, "", "", "", 0, false
	}
	if y, o, is := stepOf(s); is && o != "" && y.Equal(x) {
		return x, o, v, "", 2, true
	}
	if s.E.Op != csrc.Binary || s.E.Text != "=" {
		return nil, "", "", "", 0, false
	}
	o := one(s.E.Kids[1])
	if o == "" {
		return nil, "", "", "", 0, false
	}
	if s.E.Kids[0].Equal(x) {
		return x, o, v, "", 2, true
	}
	if t := (place{p.list, p.at + 1}).next(); s.E.Kids[0].Op == csrc.Name && t != nil && t.Kind == csrc.Simple && t.E.Op == csrc.Binary &&
		t.E.Text == "=" && t.E.Kids[0].Equal(x) && uncast(t.E.Kids[1]).Equal(s.E.Kids[0]) {
		return x, o, v, s.E.Kids[0].Text, 3, true
	}
	return nil, "", "", "", 0, false
}

func stepHabit(c *change) bool {
	reads := func(name string) int {
		n := 0
		for _, s := range c.allSlots() {
			if (*s.at).Op == csrc.Name && (*s.at).Text == name && !s.stored {
				n++
			}
		}
		return n
	}
	for _, p := range c.places() {
		x, op, v, w, n, ok := steps(p)
		if !ok || c.local(v) == nil || w != "" && (c.local(w) == nil || reads(w) != 1) {
			continue
		}
		post := &csrc.Expr{Op: csrc.Post, Text: op, Kids: []*csrc.Expr{x.Clone()}}
		inside := 0 // reads of v in the statements that go
		for i := 0; i < n; i++ {
			for _, s := range slots(place{p.list, p.at + i}) {
				if (*s.at).Op == csrc.Name && (*s.at).Text == v && !s.stored {
					inside++
				}
			}
		}
		behind := place{p.list, p.at + n}
		if behind.at < len(*p.list) && evaluatedOnce(behind.stmt()) && reads(v) == inside+1 {
			if s, ok := firstUse(behind, csrc.N(v)); ok {
				*s.at = post
				p.replace(n)
				return true
			}
		}
		if reads(v) > inside {
			p.stmt().E.Kids[1] = post
			place{p.list, p.at + 1}.replace(n - 1)
			return true
		}
	}
	return false
}

func gotos(f *csrc.File) int {
	n := 0
	for _, p := range (&change{f: f}).places() {
		if p.stmt().Kind == csrc.Goto {
			n++
		}
	}
	return n
}

// bringHome puts code that one goto leads to, and that nothing runs into, in the place of the goto. The compiler, or a tool after
// it, moved such a block out of the way because it seldom runs: "if (a) goto L; M: x; return; L: y; goto M;" was
// "if (a) { y; } x; return;".
func bringHome(c *change) bool {
	ps := c.places()
	from := map[string][]place{}
	for _, p := range ps {
		if s := p.stmt(); s.Kind == csrc.Goto {
			from[s.Label] = append(from[s.Label], p)
		}
	}
	for _, p := range ps {
		l := *p.list
		if s := p.stmt(); s.Kind != csrc.Label || p.at == 0 || !leaves(l[p.at-1]) || len(from[s.Label]) != 1 {
			continue
		}
		end := p.at + 1
		for end < len(l) && !leaves(l[end]) {
			end++
		}
		if end == len(l) {
			continue
		}
		block := append([]*csrc.Stmt(nil), l[p.at+1:end+1]...)
		at := from[p.stmt().Label][0]
		if holds(block, at.stmt()) || at.list == p.list && at.at > p.at {
			continue
		}
		p.replace(end + 1 - p.at) // it lies behind the goto, or in a list that the goto is not in
		at.replace(1, block...)
		return true
	}
	return false
}

// eitherHabit sees the value of "a || b" as the compiler lays it out: "if (!a) { v = b; if (v) goto T; goto L; } T: v = 1; L:".
func eitherHabit(c *change) bool {
	for _, p := range c.places() {
		s, l := p.stmt(), *p.list
		if s.Kind != csrc.If || len(s.Else) > 0 || len(s.Body) < 3 || p.at+3 >= len(l) {
			continue
		}
		one, end := l[p.at+1], l[p.at+3]
		v, k, ok := set(l[p.at+2])
		if one.Kind != csrc.Label || end.Kind != csrc.Label || !ok || k.Op != csrc.Number || k.Text != "1" {
			continue
		}
		b := s.Body
		w, x, ok := set(b[0])
		if !ok || b[1].Kind != csrc.If || len(b[1].Else) > 0 || len(b[1].Body) != 1 || b[1].Body[0].Kind != csrc.Goto {
			continue
		}
		rest, zero := b[2:], w == v
		if u, e, is := set(rest[0]); is && u == v && len(rest) == 2 {
			from := uncast(e)
			zero, rest = e.Op == csrc.Number && e.Text == "0" || from.Op == csrc.Name && from.Text == w, rest[1:]
		}
		if !zero || len(rest) != 1 || rest[0].Kind != csrc.Goto {
			continue
		}
		yes, first, second := truth(b[1].E, false), b[1].Body[0].Label, rest[0].Label
		name := func(e *csrc.Expr) bool { e = uncast(e); return e.Op == csrc.Name && e.Text == w }
		switch {
		case name(yes) || yes.Op == csrc.Binary && yes.Text == "!=" && name(yes.Kids[0]) && yes.Kids[1].Text == "0":
			ok = first == one.Label && second == end.Label
		case yes.Op == csrc.Unary && yes.Text == "!" && name(yes.Kids[0]) || yes.Op == csrc.Binary && yes.Text == "==" && name(yes.Kids[0]) && yes.Kids[1].Text == "0":
			ok = first == end.Label && second == one.Label
		default:
			ok = false
		}
		if !ok {
			continue
		}
		if w != v {
			outside := false
			for _, q := range c.places() {
				outside = outside || q.list != &s.Body && q.stmt() != s && reads(q, w)
			}
			if outside {
				continue
			}
		}
		p.replace(3, one, &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("=", csrc.N(v), csrc.Bin("||", not(s.E), x))})
		return true
	}
	return false
}

// reads reports whether the statement at p, without the ones inside it, reads name.
func reads(p place, name string) bool {
	for _, s := range slots(p) {
		if (*s.at).Op == csrc.Name && (*s.at).Text == name && !s.stored {
			return true
		}
	}
	return false
}

// dropNeedless takes out a goto to what comes next anyway, at the end of an arm.
func dropNeedless(c *change) bool {
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Goto && p.at == len(*p.list)-1 && c.goesOnTo(p.list)[s.Label] {
			p.replace(1)
			return true
		}
	}
	return false
}

// holds reports whether the statements hold s.
func holds(l []*csrc.Stmt, s *csrc.Stmt) bool {
	for _, q := range l {
		if q == s || holds(q.Body, s) || holds(q.Else, s) {
			return true
		}
	}
	return false
}

// changeLoopFromLabel is changeLoop for a loop that is still a label and a goto.
func changeLoopFromLabel(c *change) bool {
	have := false
	for _, p := range c.places() {
		k := p.stmt().Kind
		have = have || k == csrc.While || k == csrc.DoWhile || k == csrc.For
	}
	n := gotos(c.f)
	if !changeLoop(c) || have && gotos(c.f) >= n {
		return false
	}
	for _, p := range c.places() { // code that leaves in the middle is no loop, only a block that lies behind another
		if s := p.stmt(); s.Kind == csrc.For && s.E == nil {
			for _, q := range s.Body[:max(len(s.Body)-1, 0)] {
				if leaves(q) {
					return false
				}
			}
		}
	}
	return true
}

// copyShortTail is copyTail where what is copied is a lone return.
func copyShortTail(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		if p.stmt().Kind != csrc.Goto {
			return false
		}
		t, ok := c.label(p.stmt().Label)
		return ok && t.next() != nil && t.next().Kind == csrc.Return
	})
	if !ok {
		return false
	}
	t, _ := c.label(p.stmt().Label)
	p.replace(1, t.next().Clone())
	return true
}

// InOrderJoined is InOrder that also joins a tail two ways end with, for a draft that is kept as it stands.
func InOrderJoined(f *csrc.File) *csrc.File {
	return structure(f, dropNeedless, gotoToIf, gotoToElse, changeLoopFromLabel, sharedTail)
}

// sharedTail: "if (c) { a; L: t; return; } b; goto L;" is "if (!c) { b; } else { a; } L: t; return;". The compiler
// joins the same end of two ways; a draft shows the join as a jump back into the arm of the if.
func sharedTail(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind != csrc.If || len(s.Else) != 0 {
			continue
		}
		for k, label := range s.Body {
			if label.Kind != csrc.Label {
				continue
			}
			tail := s.Body[k:]
			if end := last(tail); end.Kind != csrc.Return && end.Kind != csrc.Goto {
				continue
			}
			list := *p.list
			for j := p.at + 1; j < len(list); j++ {
				if list[j].Kind == csrc.Label {
					break // another way comes in here
				}
				if list[j].Kind != csrc.Goto || list[j].Label != label.Label {
					continue
				}
				other := append([]*csrc.Stmt(nil), list[p.at+1:j]...)
				arm := append([]*csrc.Stmt(nil), s.Body[:k]...)
				made := &csrc.Stmt{Kind: csrc.If, E: not(s.E), Body: other, Else: arm}
				p.replace(j+1-p.at, append([]*csrc.Stmt{made}, tail...)...)
				return true
			}
		}
	}
	return false
}

// jumpsToBlocks writes every jump of a source as ifs and loops in one change. A source with gotos is often no nearer
// after one of them than before it.
func jumpsToBlocks(c *change) bool {
	made := InOrderJoined(c.f)
	if made.String() == c.f.String() {
		return false
	}
	*c.f = *made
	return true
}
