package permute

import (
	"regexp"
	"slices"

	"reddington/internal/csrc"
)

// A statement behind a switch can be said once there, or once at the end of every case. The compiler joins the copies
// again, but where it puts the joined code, and which register it takes first, can differ.

// caseArm is the statements of one case of a switch: from the one behind its labels up to to.
type caseArm struct{ from, to int }

// arms are the cases of a switch that has a default, when every case that reaches the statement behind the switch does so
// from its own end: none runs on into the next, and none breaks from the middle.
func arms(s *csrc.Stmt) ([]caseArm, bool) {
	if s.Kind != csrc.Switch {
		return nil, false
	}
	var out []caseArm
	def := false
	for i := 0; i < len(s.Body); {
		if s.Body[i].Kind != csrc.Case {
			return nil, false
		}
		for ; i < len(s.Body) && s.Body[i].Kind == csrc.Case; i++ {
			def = def || s.Body[i].E == nil
		}
		a := caseArm{from: i}
		for i < len(s.Body) && s.Body[i].Kind != csrc.Case {
			i++
		}
		a.to = i
		body := s.Body[a.from:a.to]
		if len(body) == 0 || i < len(s.Body) && !leavesCase(body[len(body)-1]) {
			return nil, false
		}
		if leavesCase(body[len(body)-1]) {
			body = body[:len(body)-1]
		}
		if breaksOut(body) || slices.ContainsFunc(body, func(q *csrc.Stmt) bool { return q.Kind == csrc.Decl || q.Kind == csrc.Label }) {
			return nil, false
		}
		out = append(out, a)
	}
	return out, def && len(out) > 1
}

// breaksOut reports a break that leaves the statement around the list, not a loop or a switch inside it.
func breaksOut(l []*csrc.Stmt) bool {
	for _, s := range l {
		switch s.Kind {
		case csrc.Break:
			return true
		case csrc.While, csrc.DoWhile, csrc.For, csrc.Switch:
			continue
		}
		if breaksOut(s.Body) || breaksOut(s.Else) {
			return true
		}
	}
	return false
}

// reaches is where in s the statement behind the switch is said when the case of a says it itself, or -1 when the case
// leaves by another way and never gets there.
func reaches(s *csrc.Stmt, a caseArm) int {
	switch l := s.Body[a.to-1]; {
	case l.Kind == csrc.Break:
		return a.to - 1
	case leavesCase(l):
		return -1
	}
	return a.to
}

// sinkCaseTail moves the statement behind a switch to the end of every case of it.
func sinkCaseTail(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		n := p.next()
		if n == nil || n.Kind != csrc.Simple {
			return false
		}
		_, ok := arms(p.stmt())
		return ok
	})
	if !ok {
		return false
	}
	s, n := p.stmt(), p.next()
	all, _ := arms(s)
	for i := len(all) - 1; i >= 0; i-- {
		at := reaches(s, all[i])
		if at < 0 {
			continue
		}
		// Two steps of two different locals mean the same in either order, and each case may have its own.
		if at > all[i].from && c.stepsApart(s.Body[at-1], n) && c.one(2) {
			at--
		}
		s.Body = slices.Insert(s.Body, at, n.Clone())
	}
	place{p.list, p.at + 1}.replace(1)
	return true
}

// stepsApart reports that a and b each step a local of their own by one.
func (c *change) stepsApart(a, b *csrc.Stmt) bool {
	local := func(s *csrc.Stmt) string {
		if s.Kind != csrc.Simple {
			return ""
		}
		m := oneStep.FindStringSubmatch(s.E.String())
		if m == nil || c.local(m[1]+m[2]) == nil {
			return ""
		}
		return m[1] + m[2]
	}
	x, y := local(a), local(b)
	return x != "" && y != "" && x != y
}

var oneStep = regexp.MustCompile(`^(?:(\w+)(?:\+\+|--)|(?:\+\+|--)(\w+))$`)

// liftCaseTail is the way back: the statement that every case of a switch ends with is said once behind it.
func liftCaseTail(c *change) bool {
	shared := func(s *csrc.Stmt) *csrc.Stmt {
		all, ok := arms(s)
		if !ok {
			return nil
		}
		var tail *csrc.Stmt
		for _, a := range all {
			at := reaches(s, a)
			if at < 0 {
				continue
			}
			if at == a.from || s.Body[at-1].Kind != csrc.Simple || tail != nil && !sameStmt(tail, s.Body[at-1]) {
				return nil
			}
			tail = s.Body[at-1]
		}
		return tail
	}
	p, ok := c.pick(c.places(), func(p place) bool { return shared(p.stmt()) != nil })
	if !ok {
		return false
	}
	s := p.stmt()
	tail := shared(s)
	all, _ := arms(s)
	for i := len(all) - 1; i >= 0; i-- {
		if at := reaches(s, all[i]); at >= 0 {
			s.Body = slices.Delete(s.Body, at-1, at)
		}
	}
	p.insert(1, tail)
	return true
}
