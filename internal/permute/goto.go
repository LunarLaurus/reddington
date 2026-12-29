package permute

import (
	"math/rand"

	"reddington/internal/csrc"
)

// Unjump returns a copy of a source with as few gotos as it can be written with, by changes that leave what the function
// does: what Structure does, a break or a continue where a goto says the same, a loop where a goto goes back, and a copy of
// a short way out where several gotos share it. Every change is checked against the flow of the source it started from, and
// one that SameFlow cannot confirm is left out.
func Unjump(f *csrc.File) *csrc.File {
	ways := []func(*change) bool{bringHome, dropNeedless, gotoToIf, gotoToElse, gotoAsBreak, gotoToDefault, gotoToContinue, changeLoopFromLabel,
		backToLoop, copyWayOut}
	best := f.Clone()
	for round := 0; round < 400 && gotos(best) > 0; round++ {
		next := unjumpOnce(best, f, ways)
		if next == nil {
			break
		}
		best = next
	}
	return best
}

func unjumpOnce(best, from *csrc.File, ways []func(*change) bool) *csrc.File {
	before := gotos(best)
	for _, w := range ways {
		for try := int64(0); try < 24; try++ {
			c := &change{f: best.Clone(), r: rand.New(rand.NewSource(try))} //nolint:gosec // G404: it has to repeat
			if !w(c) {
				break
			}
			tidy(c.f)
			if gotos(c.f) < before && SameFlow(from, c.f) {
				return c.f
			}
		}
	}
	return nil
}

// Jumps says how many gotos a source has.
func Jumps(f *csrc.File) int { return gotos(f) }

func isLoop(s *csrc.Stmt) bool {
	return s.Kind == csrc.For || s.Kind == csrc.While || s.Kind == csrc.DoWhile
}

// own visits the statements that a break (or, with through, a continue) written there would belong to: not those inside a
// loop or, for a break, a switch further in.
func own(l *[]*csrc.Stmt, continues bool, visit func(place)) {
	for i, s := range *l {
		visit(place{l, i})
		if isLoop(s) || s.Kind == csrc.Switch && !continues {
			continue
		}
		own(&s.Body, continues, visit)
		own(&s.Else, continues, visit)
	}
}

// gotoAsBreak: a goto to what stands right behind a loop or a switch, from directly inside it, is a break.
func gotoAsBreak(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		if !isLoop(s) && s.Kind != csrc.Switch {
			continue
		}
		behind := map[string]bool{}
		l := *p.list
		for i := p.at + 1; i < len(l) && l[i].Kind == csrc.Label; i++ {
			behind[l[i].Label] = true
		}
		found := false
		own(&s.Body, false, func(q place) {
			if t := q.stmt(); t.Kind == csrc.Goto && behind[t.Label] && !found {
				found = true
				q.replace(1, &csrc.Stmt{Kind: csrc.Break})
			}
		})
		if found {
			return true
		}
	}
	return false
}

// gotoToDefault: "switch (x) { case 1: break; case 2: a; goto L; } y; L:" is
// "switch (x) { case 2: a; break; case 1: default: y; break; } L:".
func gotoToDefault(c *change) bool {
	for _, p := range c.places() {
		s, l := p.stmt(), *p.list
		if s.Kind != csrc.Switch {
			continue
		}
		at := p.at + 1
		for at < len(l) && l[at].Kind != csrc.Label && l[at].Kind != csrc.Case {
			at++
		}
		if at == len(l) || l[at].Kind != csrc.Label || at == p.at+1 {
			continue
		}
		var kept, group, moved []*csrc.Stmt
		for _, q := range s.Body {
			switch {
			case q.Kind == csrc.Case && q.E == nil:
				return false
			case q.Kind == csrc.Case:
				group = append(group, q)
			case q.Kind == csrc.Break && len(group) > 0: // a value that goes straight to what follows the switch
				moved, group = append(moved, group...), nil
			default:
				kept = append(append(kept, group...), q)
				group = nil
			}
		}
		if len(kept) == 0 || !leaves(last(kept)) {
			continue
		}
		body := append(append(kept, group...), moved...)
		body = append(body, &csrc.Stmt{Kind: csrc.Case})
		body = append(body, l[p.at+1:at]...)
		if !leaves(last(body)) {
			body = append(body, &csrc.Stmt{Kind: csrc.Break})
		}
		label := l[at].Label
		s.Body = body
		own(&s.Body, false, func(q place) {
			if t := q.stmt(); t.Kind == csrc.Goto && t.Label == label {
				(*q.list)[q.at] = &csrc.Stmt{Kind: csrc.Break}
			}
		})
		place{p.list, p.at + 1}.replace(at - p.at - 1)
		return true
	}
	return false
}

// gotoToContinue: a goto to the end of a loop's body, from directly inside it, is a continue.
func gotoToContinue(c *change) bool {
	for _, p := range c.places() {
		s := p.stmt()
		if !isLoop(s) {
			continue
		}
		end := map[string]bool{}
		for i := len(s.Body) - 1; i >= 0 && s.Body[i].Kind == csrc.Label; i-- {
			end[s.Body[i].Label] = true
		}
		found := false
		own(&s.Body, true, func(q place) {
			if t := q.stmt(); t.Kind == csrc.Goto && end[t.Label] && !found {
				found = true
				q.replace(1, &csrc.Stmt{Kind: csrc.Continue})
			}
		})
		if found {
			return true
		}
	}
	return false
}

// backToLoop: "L: a; if (x) { b; goto L; } c;" is "for (;;) { L: a; if (x) { b; continue; } break; } c;". The label stays
// for the gotos that come from elsewhere. Nothing is wrapped that holds a break or a continue of a loop further out.
func backToLoop(c *change) bool {
	for _, p := range c.places() {
		s, l := p.stmt(), *p.list
		if s.Kind != csrc.Label {
			continue
		}
		end := -1
		for i := p.at + 1; i < len(l); i++ {
			one := l[i : i+1]
			own(&one, true, func(q place) {
				if t := q.stmt(); t.Kind == csrc.Goto && t.Label == s.Label {
					end = i
				}
			})
		}
		if end < 0 {
			continue
		}
		body := append([]*csrc.Stmt(nil), l[p.at:end+1]...)
		held := false
		own(&body, false, func(q place) { held = held || q.stmt().Kind == csrc.Break })
		own(&body, true, func(q place) {
			k := q.stmt().Kind
			held = held || k == csrc.Continue || k == csrc.Case || k == csrc.Decl
		})
		if held {
			continue
		}
		own(&body, true, func(q place) {
			if t := q.stmt(); t.Kind == csrc.Goto && t.Label == s.Label {
				q.replace(1, &csrc.Stmt{Kind: csrc.Continue})
			}
		})
		if last(body).Kind == csrc.Continue {
			body = body[:len(body)-1]
		} else if !leaves(last(body)) {
			body = append(body, &csrc.Stmt{Kind: csrc.Break})
		}
		p.replace(end+1-p.at, &csrc.Stmt{Kind: csrc.For, Body: body})
		return true
	}
	return false
}

// maxWayOut is how many statements a way out may have to be copied to a goto that leads to it. One that a single goto
// leads to may have more: nothing is said twice for long.
const (
	maxWayOut    = 6
	maxOneWayOut = 40
)

// copyWayOut puts a copy of the short run from a label to its return in the place of a goto there.
func copyWayOut(c *change) bool {
	runs := map[string][]*csrc.Stmt{}
	from := map[string]int{}
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Goto {
			from[s.Label]++
		}
	}
	for _, p := range c.places() {
		s, l := p.stmt(), *p.list
		if s.Kind != csrc.Label {
			continue
		}
		var run []*csrc.Stmt
		most := maxWayOut
		if from[s.Label] == 1 {
			most = maxOneWayOut
		}
		for i := p.at + 1; i < len(l) && len(run) < most; i++ {
			k := l[i].Kind
			if k == csrc.Label {
				continue
			}
			if k != csrc.Simple && k != csrc.Return && !onlyComputes(l[i]) {
				break
			}
			run = append(run, l[i])
			if k == csrc.Return {
				runs[s.Label] = run
				break
			}
		}
	}
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Goto && runs[s.Label] != nil {
			p.replace(1, csrc.CloneList(runs[s.Label])...)
			return true
		}
	}
	return false
}

// onlyComputes is an "if" whose arms only compute and return.
func onlyComputes(s *csrc.Stmt) bool {
	if s.Kind != csrc.If {
		return false
	}
	for _, l := range [][]*csrc.Stmt{s.Body, s.Else} {
		for _, q := range l {
			if q.Kind != csrc.Simple && q.Kind != csrc.Return && !onlyComputes(q) {
				return false
			}
		}
	}
	return true
}
