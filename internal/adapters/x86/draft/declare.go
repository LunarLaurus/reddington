package draft

import "strings"

// ImportedFunction is what the Microsoft C++ name of an imported function says about it.
type ImportedFunction struct {
	Class, Method string
	Declaration   string // as it stands inside the class
	Static        bool
	Types         map[string]string // the classes and structures named, with "class" or "struct"
}

// ReadImport reads a name like ?Get@CThing@@QAEHH@Z, or ?Make@@YAPAVCThing@@XZ for a __cdecl function of no class, whose
// Class is empty. It takes public functions that are not special and not virtual; a class or structure may be passed and returned by value.
func ReadImport(name string) (*ImportedFunction, bool) {
	rest, ok := strings.CutPrefix(name, "?")
	if !ok || strings.HasPrefix(rest, "?") {
		return nil, false
	}
	d := &demangler{s: rest}
	m := &ImportedFunction{Method: d.identifier(), Types: map[string]string{}}
	// A name followed by @ alone is a function of no class.
	free := d.take("@")
	if !free {
		m.Class = d.identifier()
	}
	if d.bad || m.Method == "" || (!free && (m.Class == "" || !d.take("@"))) {
		return nil, false
	}
	prefix, suffix := "", ""
	switch {
	case free && d.take("YA"):
	case free:
		return nil, false
	case d.take("QAE"):
	case d.take("QBE"):
		suffix = " const"
	case d.take("SA"):
		prefix, m.Static = "static ", true
	default:
		return nil, false
	}
	value := func(result bool) string {
		if result {
			d.take("?A")
		}
		for code, kind := range map[string]string{"V": "class", "U": "struct"} {
			if d.take(code) {
				t := d.class(kind)
				m.Types[d.classes[len(d.classes)-1]] = kind
				return t
			}
		}
		return d.typ(result)
	}
	ret := value(true)
	var params []string
	if !d.take("X") {
		for !d.bad && !d.take("@") {
			if d.s != "" && d.s[0] >= '0' && d.s[0] <= '9' {
				i := int(d.s[0] - '0')
				if i >= len(d.types) {
					return nil, false
				}
				params, d.s = append(params, d.types[i]), d.s[1:]
				continue
			}
			before := len(d.s)
			t := value(false)
			if before-len(d.s) > 1 {
				d.types = append(d.types, t)
			}
			params = append(params, t)
		}
	}
	if d.bad || d.s != "Z" {
		return nil, false
	}
	for _, t := range append([]string{ret}, params...) {
		f := strings.Fields(strings.TrimPrefix(t, "const "))
		if len(f) > 1 && (f[0] == "class" || f[0] == "struct") {
			m.Types[f[1]] = f[0]
		}
	}
	list := strings.Join(params, ", ")
	if list == "" {
		list = "void"
	}
	m.Declaration = prefix + ret + " " + m.Method + "(" + list + ")" + suffix + ";"
	return m, true
}
