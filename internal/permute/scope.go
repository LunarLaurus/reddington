package permute

import (
	"slices"

	"reddington/internal/csrc"
)

// scopeBlock: a declaration and the statements that use it go into a block of their own. Visual C++ 6 lets the locals of
// blocks whose lives do not overlap share stack slots, so where a block ends decides stack offsets that no order of
// declarations does: a rectangle built after a loop lands in the slots the loop's locals had.
func scopeBlock(c *change) bool {
	p, ok := c.pick(c.places(), func(p place) bool {
		s := p.stmt()
		return s.Kind == csrc.Decl && scopeEnd(*p.list, p.at) >= 0
	})
	if !ok {
		return false
	}
	list := *p.list
	least := scopeEnd(list, p.at)
	most := least
	for most+1 < len(list) && list[most+1].Kind != csrc.Case {
		most++
	}
	end := least + c.r.Intn(most-least+1)
	if p.list == &c.f.Func.Body && p.at == 0 && end == len(list)-1 {
		return false
	}
	block := &csrc.Stmt{Kind: csrc.Block, Body: append([]*csrc.Stmt(nil), list[p.at:end+1]...)}
	rest := append(slices.Clone(list[:p.at]), block)
	rest = append(rest, list[end+1:]...)
	*p.list = rest
	return true
}

// scopeEnd is the last statement of list that has to be in a block which starts at the declaration at from: the last to use
// what it, or any declaration up to there, declares. It is -1 when the block would cut through the cases of a switch.
func scopeEnd(list []*csrc.Stmt, from int) int {
	end := from
	for i := from; i <= end; i++ {
		switch list[i].Kind {
		case csrc.Case:
			return -1
		case csrc.Decl:
			for j := len(list) - 1; j > end; j-- {
				if mentions(list[j], list[i].Label) {
					end = j
					break
				}
			}
		}
	}
	return end
}

// mentions says whether a statement, or one inside it, names name.
func mentions(s *csrc.Stmt, name string) bool {
	for _, e := range []*csrc.Expr{s.E, s.Init, s.Step} {
		if e != nil && uses(e, name) {
			return true
		}
	}
	for _, l := range [][]*csrc.Stmt{s.Body, s.Else} {
		for _, k := range l {
			if mentions(k, name) {
				return true
			}
		}
	}
	return false
}
