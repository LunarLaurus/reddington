package permute

import (
	"regexp"
	"strings"

	"reddington/internal/csrc"
)

// sameWidth are the types that may stand for one another without moving a member.
var sameWidth = [][]string{
	{"int", "long", "unsigned int", "unsigned long"},
	{"char", "unsigned char", "signed char", "bool"},
	{"short", "unsigned short"},
}

var declaredWord = regexp.MustCompile(`\b(unsigned int|unsigned long|unsigned short|unsigned char|signed char|int|long|short|char|bool|void)\b`)

// declaredType: a declaration in front of the function says another type: a member keeps its width, so the layout stays,
// while what a member function or an outside function takes or returns may be any plain type. The caller's code follows
// the callee's declaration, so a wrong one there shows as other registers, extensions and tests in the function.
func declaredType(c *change) bool {
	var all []func()
	other := func(from string, among []string) (string, bool) {
		var to []string
		for _, t := range among {
			if t != from {
				to = append(to, t)
			}
		}
		if len(to) == 0 {
			return "", false
		}
		return to[c.r.Intn(len(to))], true
	}
	alike := func(t string) []string {
		for _, g := range sameWidth {
			for _, x := range g {
				if x == t {
					return g
				}
			}
		}
		return nil
	}
	anyType := []string{"int", "bool", "char", "unsigned char", "short", "unsigned short"}
	for _, item := range c.f.Items {
		it := item
		switch it.Kind {
		case csrc.Proto:
			if it.Ret == "void" || plain(it.Ret) {
				all = append(all, func() {
					if t, ok := other(it.Ret, anyType); ok {
						it.Ret = t
					}
				})
			}
		case csrc.Struct:
			for i := range it.Members {
				m := &it.Members[i]
				if m.Raw == "" {
					if m.Suffix == "" && alike(m.Type) != nil {
						all = append(all, func() { m.Type, _ = other(m.Type, alike(m.Type)) })
					}
					continue
				}
				// a member function that is only declared: a body would be changed along with what it says
				if !strings.Contains(m.Raw, "(") || strings.ContainsAny(m.Raw, "{}") || strings.Contains(m.Raw, "virtual") {
					continue
				}
				for _, at := range declaredWord.FindAllStringIndex(m.Raw, -1) {
					from, to := at[0], at[1]
					if strings.HasPrefix(strings.TrimLeft(m.Raw[to:], " "), "*") {
						continue
					}
					all = append(all, func() {
						if t, ok := other(m.Raw[from:to], anyType); ok {
							m.Raw = m.Raw[:from] + t + m.Raw[to:]
						}
					})
				}
			}
		}
	}
	if len(all) == 0 {
		return false
	}
	all[c.r.Intn(len(all))]()
	return true
}
