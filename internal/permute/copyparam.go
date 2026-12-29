package permute

import (
	"slices"
	"strings"

	"reddington/internal/csrc"
)

// copyParameter: the function walks a local copy of a parameter, `T *q = p;`, and leaves the parameter as it came. Visual C++
// then loads the parameter where the copy is declared, in front of a loop's guard, and not where the loop first reads it.
func copyParameter(c *change) bool {
	var ps []csrc.Var
	for _, v := range c.f.Func.Params {
		if v.Suffix == "" && (plain(v.Type) || strings.HasSuffix(v.Type, "*")) && c.mentions(v.Name) > 0 {
			ps = append(ps, v)
		}
	}
	if len(ps) == 0 {
		return false
	}
	v := ps[c.r.Intn(len(ps))]
	name := c.fresh()
	c.rename(v.Name, name)
	at := 0
	body := c.f.Func.Body
	for at < len(body) && body[at].Kind == csrc.Decl && c.one(2) {
		at++
	}
	d := &csrc.Stmt{Kind: csrc.Decl, Type: v.Type, Label: name, E: csrc.N(v.Name)}
	c.f.Func.Body = slices.Insert(slices.Clone(body), at, d)
	return true
}
