package draft

// step is a variable stepped by one: x, the instruction that does it, and the variable that holds the new value until x gets it.
type step struct {
	x, t *value
	op   string
	at   uint32
}

// is reports whether v is what x becomes.
func (p *step) is(v *value) bool {
	return p.t != nil && v == p.t || v.kind == operation && v.at == p.at
}

func stepOf(x, v *value) (step, bool) {
	if v == nil || x.kind != variable || v.kind != operation || v.at == 0 || v.op != "+" && v.op != "-" || !v.b.is(1) || v.a != x || x.size == 4 && x.typ.pointer() {
		return step{}, false
	}
	return step{x: x, op: v.op, at: v.at}, true
}

// stepHome lets a variable take its next value where the code works it out. The new value has a variable t of its own when several
// ways round the loop hand it over: "t = i + 1; ...; i = t; goto again; ...; i = t; goto again". It is "i = i + 1" when no way
// from there reads i as it was.
func stepHome(body map[uint32][]*stmt, order []uint32) {
	for _, b := range order {
		for i := 0; i < len(body[b]); i++ {
			s := body[b][i]
			if s.kind != assignTo || s.to == nil || s.to.kind != variable || s.v == nil || s.v.kind != operation || s.v.b.kind != constant || s.v.a.kind != variable || s.v.a.size != s.to.size {
				continue
			}
			p := &step{x: s.v.a, t: s.to, op: s.v.op, at: s.v.at}
			if p.at == 0 || p.x == p.t || !p.home(body, b, i) {
				continue
			}
			for _, q := range order {
				var n []*stmt
				for j, r := range body[q] {
					if q == b && j == i {
						n = append(n, &stmt{kind: assignTo, to: p.x, v: s.v})
					} else {
						n = append(n, p.behind(r))
					}
				}
				body[q] = n
			}
		}
	}
}

// home reports whether every way from statement i of block b gives x the new value before it reads the old one or leaves.
func (p *step) home(body map[uint32][]*stmt, b uint32, i int) bool {
	sets, takes := 0, false
	for _, l := range body {
		for _, s := range l {
			if s.kind == assignTo && s.to == p.t {
				sets++
			}
		}
		for _, m := range pairings(l) {
			if m.to == p.t {
				sets++
			}
			takes = takes || m.to == p.x && m.v == p.t
		}
	}
	if sets != 1 || !takes {
		return false
	}
	seen := map[uint32]bool{}
	var walk func(l []*stmt) bool
	walk = func(l []*stmt) bool {
		for _, s := range l {
			if s.kind == assignTo && s.to == p.x || p.old(s) > 0 {
				return false
			}
		}
		for _, w := range waysOut(l) {
			taken := false
			for _, m := range w.par {
				taken = taken || m.to == p.x
			}
			if taken || seen[w.to] {
				continue
			}
			seen[w.to] = true
			if !walk(body[w.to]) {
				return false
			}
		}
		return true
	}
	return walk(body[b][i+1:])
}

// way is a jump out of a block and what is assigned on it.
type way struct {
	to  uint32
	par []pairing
}

func waysOut(l []*stmt) []way {
	var out []way
	var par []pairing
	for _, s := range l {
		switch s.kind {
		case together:
			par = s.par
		case jumpTo:
			out = append(out, way{s.target, par})
		default:
			par = nil
		}
		out = append(out, waysOut(s.body)...)
		for _, a := range s.when {
			out = append(out, waysOut(a.body)...)
		}
	}
	return out
}

// stepInside looks for a variable that the code steps by one between taking it for a call and making that call. A compiler does
// that only when the step stands inside the call, "f(a[i++])": a step written behind the call is done behind it. l is the
// statements of one block, and elsewhere reports whether another block names a variable. What is behind the call names the
// stepped variable instead of "i + 1".
func stepInside(l []*stmt, elsewhere func(*value) bool) []*stmt {
	for _, m := range pairings(l) {
		if p, ok := stepOf(m.to, m.v); ok {
			l = p.inside(l, -1)
		}
		if v := m.v; m.to.kind == variable && v != nil && v.kind == operation && v.at != 0 && v.b.kind == constant && v.a == m.to {
			l = (&step{x: m.to, op: v.op, at: v.at}).before(l, v)
		}
		for i, s := range l { // the new value has a variable of its own
			if s.kind != assignTo || s.to != m.v || m.v.kind != variable {
				continue
			}
			if p, ok := stepOf(m.to, s.v); ok && !elsewhere(m.v) {
				p.t = m.v
				l = p.inside(l, i)
			}
			break
		}
	}
	return l
}

// before does the step in front of the first call that the code makes behind it, when nothing from there on reads the variable as
// it was.
func (p *step) before(l []*stmt, v *value) []*stmt {
	at, taken := -1, false
	for i, s := range l {
		if at < 0 && (s.kind == perform || s.kind == assignTo) && latest(s.v) > p.at {
			at = i
		}
		if at >= 0 && p.old(s) > 0 {
			return l
		}
		for _, m := range pairings([]*stmt{s}) {
			taken = taken || m.to == p.x && p.is(m.v)
		}
	}
	if at < 0 || !taken {
		return l
	}
	n := append(append([]*stmt(nil), l[:at]...), &stmt{kind: assignTo, to: p.x, v: v})
	for _, s := range l[at:] {
		n = append(n, p.behind(s))
	}
	return n
}

// latest is the last call that v makes.
func latest(v *value) uint32 {
	if v == nil {
		return 0
	}
	at := max(latest(v.a), latest(v.b))
	if v.kind == invoke {
		at = max(at, v.at)
	}
	for _, a := range v.args {
		at = max(at, latest(a))
	}
	return at
}

// inside puts the step into the call that is the last to read the variable. set is the statement that does the step, or -1.
func (p *step) inside(l []*stmt, set int) []*stmt {
	at := -1
	for i, s := range l {
		if i != set && p.old(s) > 0 {
			at = i
		}
	}
	if at < 0 || at < set || l[at].kind != perform && l[at].kind != assignTo || p.old(l[at]) != 1 || l[at].to != nil && p.count(l[at].to) > 0 {
		return l
	}
	in, done := p.call(l[at].v, false)
	if !done {
		return l
	}
	var n []*stmt
	for i, s := range l {
		switch {
		case i == set:
		case i < at:
			if p.t != nil && mentioned(s, p.t) {
				return l
			}
			n = append(n, s)
		case i == at:
			to := s.to
			n = append(n, &stmt{kind: s.kind, to: to, v: in})
		default:
			n = append(n, p.behind(s))
		}
	}
	return n
}

// pairings lists what the statements assign where paths meet.
func pairings(l []*stmt) []pairing {
	var out []pairing
	for _, s := range l {
		out = append(append(out, s.par...), pairings(s.body)...)
		for _, a := range s.when {
			out = append(out, pairings(a.body)...)
		}
	}
	return out
}

// mentioned reports whether s names the variable x.
func mentioned(s *stmt, x *value) bool {
	if mentions(s.to, x) || mentions(s.v, x) {
		return true
	}
	for _, p := range s.par {
		if p.to == x || mentions(p.v, x) {
			return true
		}
	}
	for _, t := range s.body {
		if mentioned(t, x) {
			return true
		}
	}
	for _, a := range s.when {
		for _, t := range a.body {
			if mentioned(t, x) {
				return true
			}
		}
	}
	return false
}

// count is how often v reads the variable as it was before the step.
func (p *step) count(v *value) int {
	switch {
	case v == nil || p.is(v):
		return 0
	case v == p.x:
		return 1
	}
	n := p.count(v.a) + p.count(v.b)
	for _, a := range v.args {
		n += p.count(a)
	}
	if v.to != nil {
		n += p.count(v.to.pointer)
	}
	return n
}

// old is how often s does. Setting the variable to something else counts too.
func (p *step) old(s *stmt) int {
	n := p.count(s.to) + p.count(s.v)
	for _, q := range s.par {
		n += p.count(q.v)
		if q.to == p.x && !p.is(q.v) {
			n++
		}
	}
	for _, t := range s.body {
		n += p.old(t)
	}
	for _, a := range s.when {
		for _, t := range a.body {
			n += p.old(t)
		}
	}
	return n
}

// call is v with the variable stepped where a call made behind the step reads it.
func (p *step) call(v *value, late bool) (*value, bool) {
	switch {
	case v == nil || v == p.x && !late:
		return v, false
	case v == p.x:
		return &value{kind: stepped, size: v.size, typ: v.typ, op: p.op, a: v}, true
	case v.kind == invoke:
		late = v.at > p.at
	}
	n := *v
	for i, a := range v.args {
		if b, ok := p.call(a, late); ok {
			n.args = append([]*value(nil), v.args...)
			n.args[i] = b
			return &n, true
		}
	}
	if a, ok := p.call(v.a, late); ok {
		n.a = a
		return &n, true
	}
	if b, ok := p.call(v.b, late); ok {
		n.b = b
		return &n, true
	}
	return v, false
}

// behind is s where the variable has been stepped.
func (p *step) behind(s *stmt) *stmt {
	var in func(v *value) *value
	in = func(v *value) *value {
		switch {
		case v == nil:
			return nil
		case p.is(v):
			return p.x
		case v.kind == variable || v.kind == parameter:
			return v
		}
		n := *v
		n.a, n.b, n.args = in(v.a), in(v.b), nil
		for _, a := range v.args {
			n.args = append(n.args, in(a))
		}
		return &n
	}
	n := *s
	n.to, n.v, n.par, n.body, n.when = in(s.to), in(s.v), nil, nil, nil
	for _, q := range s.par {
		if v := in(q.v); q.to != p.x || v != p.x {
			n.par = append(n.par, pairing{q.to, v})
		}
	}
	for _, t := range s.body {
		n.body = append(n.body, p.behind(t))
	}
	for _, a := range s.when {
		b := a
		b.body = nil
		for _, t := range a.body {
			b.body = append(b.body, p.behind(t))
		}
		n.when = append(n.when, b)
	}
	return &n
}
