package foreign

// Rules for Borland alone, from the reasons it gave for refusing drafts.

import (
	"slices"
	"strings"
)

// borlandTypes writes the decompiler's names of system types as Borland's headers declare them. A structure's tag is not
// a type's name in C.
func borlandTypes(l []token) []token {
	out := slices.Clone(l)
	for i, t := range out {
		if t.kind != 'a' || member(out, i) {
			continue
		}
		switch t.text {
		case "tagRECT", "tagMSG", "tagPOINT", "tagSIZE", "tagPAINTSTRUCT":
			out[i].text = strings.TrimPrefix(t.text, "tag")
		case "Short":
			out[i].text = "short"
		}
	}
	return out
}

// valueUsed reports whether body takes what a call of name returns.
func valueUsed(body []token, name string) bool {
	for i := 1; i+1 < len(body); i++ {
		if body[i].text == name && body[i+1].text == "(" && !member(body, i) {
			if before := body[i-1].text; before == "=" || before == "return" {
				return true
			}
		}
	}
	return false
}

// returningInt is p with int where it says void. Borland does not put the result's type into a function's name, so the
// call still names the same function.
func (p *proto) returningInt() *proto {
	out := *p
	out.ret = slices.Clone(p.ret)
	for i := range out.ret {
		if out.ret[i].text == "void" {
			out.ret[i].text = "int"
		}
	}
	return &out
}
