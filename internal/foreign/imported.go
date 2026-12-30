package foreign

// The classes that a program imports from its own libraries have no header. Their names say what each function takes,
// so a source declares what it calls, and calls a member on its object.

import (
	"fmt"
	"slices"
	"strings"

	"reddington/internal/adapters/x86/draft"
)

// Import adds a function that the program imports under its Microsoft C++ name. A class that a system header declares
// is left to it.
func (h *Header) Import(name string) {
	m, ok := draft.ReadImport(name)
	if !ok || m.Class != "" && h.System != nil && h.System(m.Class) {
		return
	}
	if h.imported == nil {
		h.imported = map[string][]*draft.ImportedFunction{}
	}
	key := m.Method
	if m.Class != "" {
		key = m.Class + "::" + m.Method
	}
	h.imported[key] = append(h.imported[key], m)
}

// imports writes "Class::Method(object, args)" of an imported class as a call on the object, and returns the
// declarations of what the body calls and the names that they declare. A static function keeps its form.
func (h *Header) imports(l []token) (out []token, declarations []string, names map[string]bool) {
	names = map[string]bool{}
	if len(h.imported) == 0 {
		return l, nil, names
	}
	used := map[string][]string{} // class -> the declarations inside it
	types := map[string]string{}
	var free []string
	note := func(known []*draft.ImportedFunction) {
		for _, d := range known {
			if d.Class == "" {
				if !slices.Contains(free, d.Declaration) {
					free = append(free, d.Declaration)
				}
			} else if !slices.Contains(used[d.Class], d.Declaration) {
				used[d.Class] = append(used[d.Class], d.Declaration)
				types[d.Class] = "class"
			}
			for name, kind := range d.Types {
				if types[name] == "" {
					types[name] = kind
				}
			}
		}
	}
	l = h.qualifyStatics(l)
	for i := 0; i < len(l); i++ {
		if i+3 < len(l) && l[i+1].text == "::" && l[i+3].text == "(" {
			known := h.imported[l[i].text+"::"+l[i+2].text]
			end := closing(l, i+3)
			if len(known) == 0 || end < 0 {
				continue
			}
			note(known)
			args := list(l[i+4 : end])
			if known[0].Static || len(args) == 0 {
				continue
			}
			made := append(lex("(("+l[i].text+" *)("), args[0]...)
			made = append(append(made, lex("))->")...), l[i+2], l[i+3])
			for k, a := range args[1:] {
				if k > 0 {
					made = append(made, token{",", 's'})
				}
				made = append(made, a...)
			}
			made = append(made, l[end])
			l = append(append(append([]token(nil), l[:i]...), made...), l[end+1:]...)
		} else if l[i].kind == 'a' && !member(l, i) && (i == 0 || l[i-1].text != "::") && i+1 < len(l) && l[i+1].text == "(" {
			if known := h.imported[l[i].text]; len(known) > 0 {
				note(known)
			}
		}
	}
	sorted := make([]string, 0, len(types))
	for name := range types {
		sorted = append(sorted, name)
	}
	slices.Sort(sorted)
	for _, name := range sorted {
		if h.System != nil && h.System(name) {
			continue
		}
		names[name] = true
		declarations = append(declarations, fmt.Sprintf("%s %s;", types[name], name))
	}
	slices.Sort(free)
	for _, f := range free {
		declarations = append(declarations, "__declspec(dllimport) "+f)
	}
	for _, name := range sorted {
		if len(used[name]) > 0 {
			declarations = append(declarations, fmt.Sprintf("class __declspec(dllimport) %s { public: %s };", name, strings.Join(used[name], " ")))
		}
	}
	return l, declarations, names
}

// qualifyStatics names the class of a static function that is called without one, where only one class has that name.
func (h *Header) qualifyStatics(l []token) []token {
	owners := map[string][]string{}
	for _, known := range h.imported {
		if known[0].Static && known[0].Class != "" {
			owners[known[0].Method] = append(owners[known[0].Method], known[0].Class)
		}
	}
	var out []token
	for i, t := range l {
		c := owners[t.text]
		if t.kind == 'a' && len(c) == 1 && !member(l, i) && (i == 0 || l[i-1].text != "::") && i+1 < len(l) && l[i+1].text == "(" {
			out = append(out, token{c[0], 'a'}, token{"::", 's'})
		}
		out = append(out, t)
	}
	return out
}
