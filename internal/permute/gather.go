package permute

import (
	"sort"
	"strconv"

	"reddington/internal/csrc"
)

// gatherLocals: two or three scalar locals become the members of one local structure. Visual C++ gives a structure's members
// neighbouring stack slots in the order they are declared, which no order of separate locals does: it decides where a plain
// local goes by how the function uses it. This reaches a difference that is in the stack offsets alone.
func gatherLocals(c *change) bool {
	plain := plainLocals(c)
	if len(plain) < 2 {
		return false
	}
	n := 2
	if len(plain) > 2 && c.one(3) {
		n = 3
	}
	var picked []place
	for range n {
		i := c.r.Intn(len(plain))
		picked = append(picked, plain[i])
		plain = append(plain[:i], plain[i+1:]...)
	}
	intoStructure(c, picked, -1)
	return true
}

// pairLocal: one scalar local becomes a member of a two-word structure whose other word nothing uses, as a size or a point
// of which the function needs one side. It takes two neighbouring slots where the local took one.
func pairLocal(c *change) bool {
	plain := plainLocals(c)
	if len(plain) == 0 {
		return false
	}
	intoStructure(c, []place{plain[c.r.Intn(len(plain))]}, c.r.Intn(2))
	return true
}

// plainLocals are the declarations of the scalar locals that a structure can take over.
func plainLocals(c *change) []place {
	declared := map[string]int{}
	var found []place
	for _, p := range c.places() {
		s := p.stmt()
		if s.Kind == csrc.For && s.Type != "" && s.Init != nil && s.Init.Op == csrc.Binary && s.Init.Kids[0].Op == csrc.Name {
			declared[s.Init.Kids[0].Text] += 2 // the loop owns it
		}
		if s.Kind != csrc.Decl {
			continue
		}
		declared[s.Label]++
		if s.Suffix == "" && scalarType(s.Type) {
			found = append(found, p)
		}
	}
	var plain []place
	for _, p := range found {
		if declared[p.stmt().Label] == 1 && c.param(p.stmt().Label) == nil {
			plain = append(plain, p)
		}
	}
	return plain
}

// intoStructure moves the picked locals into one new local structure. filler, when it is 0 or 1, is where an unused int
// member goes among one local's two.
func intoStructure(c *change, picked []place, filler int) {
	tag := ""
	for i := 0; tag == ""; i++ {
		tag = "Locals" + strconv.Itoa(i)
		for _, it := range c.f.Items {
			if it.Head == "struct "+tag {
				tag = ""
				break
			}
		}
	}
	name := c.fresh()
	item := &csrc.Item{Kind: csrc.Struct, Head: "struct " + tag}
	member := map[string]bool{}
	for _, p := range picked {
		s := p.stmt()
		item.Members = append(item.Members, csrc.Var{Type: s.Type, Name: s.Label})
		member[s.Label] = true
	}
	if filler >= 0 {
		unused := csrc.Var{Type: "int", Name: c.fresh()}
		item.Members = append(item.Members[:filler:filler], append([]csrc.Var{unused}, item.Members[filler:]...)...)
	}
	for _, s := range c.allSlots() {
		if e := *s.at; e.Op == csrc.Name && member[e.Text] {
			*s.at = &csrc.Expr{Op: csrc.Dot, Text: e.Text, Kids: []*csrc.Expr{csrc.N(name)}}
		}
	}
	// What was a declaration with a first value stays where it was, as an assignment; a bare one goes. The lists are
	// changed from their ends, so that the places still to do stay where they are.
	sort.Slice(picked, func(i, j int) bool { return picked[i].at > picked[j].at })
	for _, p := range picked {
		s := p.stmt()
		if s.E == nil {
			*p.list = append((*p.list)[:p.at:p.at], (*p.list)[p.at+1:]...)
			continue
		}
		member := &csrc.Expr{Op: csrc.Dot, Text: s.Label, Kids: []*csrc.Expr{csrc.N(name)}}
		(*p.list)[p.at] = &csrc.Stmt{Kind: csrc.Simple, E: csrc.Bin("=", member, s.E)}
	}
	c.f.Items = append(c.f.Items, item)
	c.f.Func.Body = append([]*csrc.Stmt{{Kind: csrc.Decl, Type: tag, Label: name}}, c.f.Func.Body...)
}

// scalarType says whether a local of this type is one machine value: a pointer or a built-in number.
func scalarType(t string) bool {
	if csrc.Pointer(t) {
		return true
	}
	switch t {
	case "char", "signed char", "unsigned char", "short", "unsigned short", "int", "unsigned int", "unsigned", "long",
		"unsigned long", "float", "BYTE", "WORD", "DWORD":
		return true
	}
	return false
}
