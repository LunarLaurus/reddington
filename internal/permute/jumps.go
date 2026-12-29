package permute

import (
	"strconv"

	"reddington/internal/csrc"
)

// freshLabel is a label that the function does not use yet.
func (c *change) freshLabel() string {
	used := map[string]bool{}
	for _, p := range c.places() {
		if s := p.stmt(); s.Kind == csrc.Label || s.Kind == csrc.Goto {
			used[s.Label] = true
		}
	}
	name := "L"
	for i := 1; used[name]; i++ {
		name = "L" + strconv.Itoa(i)
	}
	return name
}

// ifToGoto is gotoToIf the other way round: "if (c) { x; } y;" becomes "if (!c) goto L; x; L: y;", and with an else
// "if (!c) goto L; x; goto M; L: z; M: y;". A compiler lays the blocks of the two out differently.
func ifToGoto(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		return s.Kind == csrc.If && len(s.Body) > 0 && (len(s.Body) != 1 || s.Body[0].Kind != csrc.Goto || len(s.Else) != 0)
	})
	if !ok {
		return false
	}
	s := p.stmt()
	to := c.freshLabel()
	out := []*csrc.Stmt{{Kind: csrc.If, E: not(s.E), Body: []*csrc.Stmt{{Kind: csrc.Goto, Label: to}}}}
	out = append(out, s.Body...)
	end := ""
	if len(s.Else) > 0 {
		if !leaves(last(s.Body)) {
			for end = c.freshLabel(); end == to; end += "e" {
			}
			out = append(out, &csrc.Stmt{Kind: csrc.Goto, Label: end})
		}
		out = append(out, &csrc.Stmt{Kind: csrc.Label, Label: to})
		out = append(out, s.Else...)
		to = end
	}
	if to != "" {
		out = append(out, &csrc.Stmt{Kind: csrc.Label, Label: to})
		if p.at == len(*p.list)-1 { // a label needs a statement behind it
			out = append(out, &csrc.Stmt{Kind: csrc.Empty})
		}
	}
	p.replace(1, out...)
	return true
}

// crossJump: two places that end alike, with a statement that leaves, share the ending: one of them jumps to the other.
func crossJump(c *change) bool {
	type pair struct {
		from, to place
		n        int
	}
	var ends []place // the statements that leave and close their list
	for _, p := range c.places() {
		if p.at == len(*p.list)-1 && (p.stmt().Kind == csrc.Return || p.stmt().Kind == csrc.Goto) {
			ends = append(ends, p)
		}
	}
	var all []pair
	for i, a := range ends {
		for j, b := range ends {
			if i == j || a.list == b.list {
				continue
			}
			x, y := *a.list, *b.list
			for n := 1; n <= len(x) && n <= len(y); n++ {
				s, t := x[len(x)-n], y[len(y)-n]
				if s.Kind == csrc.Decl || s.Kind == csrc.Label || !sameStmt(s, t) {
					break
				}
				if n > 1 || s.Kind == csrc.Return && s.E != nil {
					all = append(all, pair{place{a.list, len(x) - n}, place{b.list, len(y) - n}, n})
				}
			}
		}
	}
	if len(all) == 0 {
		return false
	}
	f := all[c.r.Intn(len(all))]
	name := c.freshLabel()
	if f.to.at > 0 && (*f.to.list)[f.to.at-1].Kind == csrc.Label {
		name = (*f.to.list)[f.to.at-1].Label
	}
	labelled := f.to.at > 0 && (*f.to.list)[f.to.at-1].Kind == csrc.Label
	// The jump first: the label moves the statements behind it, and the two lists differ.
	f.from.replace(f.n, &csrc.Stmt{Kind: csrc.Goto, Label: name})
	if !labelled {
		f.to.replace(1, &csrc.Stmt{Kind: csrc.Label, Label: name}, f.to.stmt())
	}
	return true
}
