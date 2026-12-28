package draft

import "strings"

// memberImport is a public, non-virtual member function that a DLL exports under its Microsoft C++ name.
type memberImport struct {
	class, method, ret string
	params             []string
	classes            []string // the classes and structures the types name
}

// parseMember reads a name like ?GetByteProperty@CDataObject@@QAEEHH@Z. It takes only what draft can write: a public,
// non-virtual, non-static __thiscall method of a class without a scope, whose parameters and result each fit one register.
func parseMember(name string) (*memberImport, bool) {
	rest, ok := strings.CutPrefix(name, "?")
	if !ok || strings.HasPrefix(rest, "?") {
		return nil, false
	}
	d := &demangler{s: rest}
	method, class := d.identifier(), d.identifier()
	if d.bad || method == "" || class == "" || !d.take("@") || (!d.take("QAE") && !d.take("QBE")) {
		return nil, false
	}
	m := &memberImport{class: class, method: method}
	m.ret = d.typ(true)
	if !d.take("X") {
		for !d.bad && !d.take("@") {
			if d.s != "" && d.s[0] >= '0' && d.s[0] <= '9' { // a parameter type seen before
				i := int(d.s[0] - '0')
				if i >= len(d.types) {
					return nil, false
				}
				m.params, d.s = append(m.params, d.types[i]), d.s[1:]
				continue
			}
			before := len(d.s)
			t := d.typ(false)
			if before-len(d.s) > 1 {
				d.types = append(d.types, t)
			}
			m.params = append(m.params, t)
		}
	}
	if d.bad || d.s != "Z" {
		return nil, false
	}
	m.classes = d.classes
	return m, true
}

type demangler struct {
	s       string
	names   []string
	types   []string
	classes []string
	bad     bool
}

func (d *demangler) take(prefix string) bool {
	rest, ok := strings.CutPrefix(d.s, prefix)
	if ok {
		d.s = rest
	}
	return ok
}

// identifier reads a name ended by @, or a digit that stands for one read before.
func (d *demangler) identifier() string {
	if d.s != "" && d.s[0] >= '0' && d.s[0] <= '9' {
		i := int(d.s[0] - '0')
		d.s = d.s[1:]
		if i >= len(d.names) {
			d.bad = true
			return ""
		}
		return d.names[i]
	}
	name, rest, ok := strings.Cut(d.s, "@")
	if !ok || name == "" || strings.HasPrefix(name, "?") {
		d.bad = true
		return ""
	}
	d.s = rest
	d.names = append(d.names, name)
	return name
}

var basicTypes = map[byte]string{'C': "signed char", 'D': "char", 'E': "unsigned char", 'F': "short", 'G': "unsigned short",
	'H': "int", 'I': "unsigned int", 'J': "long", 'K': "unsigned long"}

// class reads the name of a class or structure after its V or U.
func (d *demangler) class(kind string) string {
	name := d.identifier()
	if !d.take("@") {
		d.bad = true
	}
	d.classes = append(d.classes, name)
	return kind + " " + name
}

func (d *demangler) typ(result bool) string {
	switch {
	case result && d.take("X"):
		return "void"
	case d.take("_N"):
		return "bool"
	case d.take("PA"):
		return d.pointee() + " *"
	case d.take("PB"):
		return "const " + d.pointee() + " *"
	case d.take("AA"):
		return d.pointee() + " &"
	case d.take("AB"):
		return "const " + d.pointee() + " &"
	case d.s != "" && basicTypes[d.s[0]] != "":
		t := basicTypes[d.s[0]]
		d.s = d.s[1:]
		return t
	}
	d.bad = true
	return ""
}

func (d *demangler) pointee() string {
	switch {
	case d.take("X"):
		return "void"
	case d.take("V"):
		return d.class("class")
	case d.take("U"):
		return d.class("struct")
	}
	return d.typ(false)
}
