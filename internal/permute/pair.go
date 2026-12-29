package permute

import (
	"strings"

	"reddington/internal/csrc"
)

// pairName is the structure that two arguments are passed as. Its copy constructor is what makes the compiler build the
// argument member by member in the space it has made for it, rather than push each value.
const pairName = "Pair"

const pairDecl = "struct Pair { long x, y; Pair(const Pair& o) : x(o.x), y(o.y) {} };"

var pairable = map[string]bool{"int": true, "unsigned int": true, "long": true, "unsigned long": true, "void *": true, "char *": true}

// passPair: two arguments of one call that stand side by side are one structure of two words, passed by value. A
// decompiler shows such a structure as the two values it holds.
func passPair(c *change) bool {
	type spot struct {
		call *csrc.Expr
		item *csrc.Item
		n    int // the first of the two arguments
	}
	protos := map[string]*csrc.Item{}
	for _, it := range c.f.Items {
		if it.Kind == csrc.Proto && it.V.Name != c.f.Func.Name {
			protos[it.V.Name] = it
		}
	}
	params := func(it *csrc.Item) (string, []string, string, bool) {
		open, end := strings.Index(it.Text, "("), strings.LastIndex(it.Text, ")")
		if open < 0 || end < open {
			return "", nil, "", false
		}
		list := strings.Split(it.Text[open+1:end], ",")
		for i := range list {
			list[i] = strings.TrimSpace(list[i])
		}
		return it.Text[:open+1], list, it.Text[end:], true
	}
	var spots []spot
	uses := map[string]int{}
	for _, s := range c.allSlots() {
		e := *s.at
		if e.Op == csrc.Name {
			uses[e.Text]++
		}
		if e.Op != csrc.Call || e.Kids[0].Op != csrc.Name || protos[e.Kids[0].Text] == nil {
			continue
		}
		it := protos[e.Kids[0].Text]
		_, list, _, ok := params(it)
		if !ok || len(list) != len(e.Kids)-1 {
			continue
		}
		for n := 0; n+1 < len(list); n++ {
			a, b := e.Kids[n+1], e.Kids[n+2]
			if pairable[list[n]] && pairable[list[n+1]] && (a.Op == csrc.Name || a.Op == csrc.Arrow) && (b.Op == csrc.Name || b.Op == csrc.Arrow) {
				spots = append(spots, spot{e, it, n})
			}
		}
	}
	if len(spots) == 0 {
		return false
	}
	s := spots[c.r.Intn(len(spots))]
	head, list, tail, _ := params(s.item)
	first, second := s.call.Kids[s.n+1], s.call.Kids[s.n+2]
	arg := &csrc.Expr{Op: csrc.Unary, Text: "*", Kids: []*csrc.Expr{{Op: csrc.Cast, Text: pairName + " *",
		Kids: []*csrc.Expr{csrc.Un("&", first)}}}}
	// Two parameters of the function that nothing else reads are the same structure in the function's own list.
	own := func(e *csrc.Expr) int {
		for i, p := range c.f.Func.Params {
			if e.Op == csrc.Name && p.Name == e.Text && uses[e.Text] == 1 {
				return i
			}
		}
		return -1
	}
	if i, j := own(first), own(second); i >= 0 && j == i+1 && !strings.Contains(c.f.Func.Name, "::") {
		c.f.Func.Params[i] = csrc.Var{Type: pairName, Name: first.Text}
		c.f.Func.Params = append(c.f.Func.Params[:j], c.f.Func.Params[j+1:]...)
		arg = first
	}
	list = append(append(list[:s.n:s.n], pairName), list[s.n+2:]...)
	s.item.Text = head + strings.Join(list, ", ") + tail
	s.call.Kids = append(append(s.call.Kids[:s.n+1:s.n+1], arg), s.call.Kids[s.n+3:]...)
	for _, it := range c.f.Items {
		if it.Text == pairDecl {
			return true
		}
	}
	c.f.Items = append([]*csrc.Item{{Kind: csrc.Raw, Text: pairDecl}}, c.f.Items...)
	c.f.Known = append(c.f.Known, pairName)
	return true
}
