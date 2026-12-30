package foreign

import (
	"regexp"
	"sort"
	"strings"
)

// addressed matches a function named after its address.
var addressed = regexp.MustCompile(`^(?:\w+_)?[0-9a-f]{8}$`)

type learnt struct {
	aggregates map[string][]token // name -> "struct name { data members }"
	externs    map[string]string
	protos     map[string]string
	defined    map[string]bool // the prototype comes from the function itself
}

// Learn makes a header of what a project's matched sources say: the data members of their structures, their globals and
// the signatures of their functions. Each source proved its code, so a type from one is better than a decompiler's guess.
// Of two structures with one name the one with more members is kept, and a function's own definition wins over a
// declaration of it elsewhere.
func Learn(sources []string) string {
	k := learnFrom(sources)
	var b strings.Builder
	for _, n := range sorted(k.aggregates) {
		b.WriteString("struct " + n + ";\n")
	}
	for _, n := range sorted(k.aggregates) {
		b.WriteString(k.aggregate(n))
	}
	for _, m := range []map[string]string{k.externs, k.protos} {
		for _, n := range sorted(m) {
			b.WriteString(m[n] + ";\n")
		}
	}
	return b.String()
}

// Entry is one declaration of what Learn makes, fit to be added to a header on its own.
type Entry struct {
	Name string
	// Aggregate says that the entry defines a structure.
	Aggregate bool
	// Text is the declaration, after a forward declaration of each other structure it names.
	Text string
}

// Entries is what Learn makes, one declaration at a time: structures, then globals, then functions.
func Entries(sources []string) []Entry {
	k := learnFrom(sources)
	var out []Entry
	add := func(name, decl string, aggregate bool) {
		var forward strings.Builder
		seen := map[string]bool{name: true}
		for _, t := range lex(decl) {
			if _, ok := k.aggregates[t.text]; ok && !seen[t.text] {
				seen[t.text] = true
				forward.WriteString("struct " + t.text + ";\n")
			}
		}
		out = append(out, Entry{Name: name, Aggregate: aggregate, Text: forward.String() + decl})
	}
	for _, n := range sorted(k.aggregates) {
		add(n, k.aggregate(n), true)
	}
	for _, m := range []map[string]string{k.externs, k.protos} {
		for _, n := range sorted(m) {
			add(n, m[n]+";\n", false)
		}
	}
	return out
}

func learnFrom(sources []string) *learnt {
	k := &learnt{aggregates: map[string][]token{}, externs: map[string]string{}, protos: map[string]string{}, defined: map[string]bool{}}
	for _, src := range sources {
		k.read(lex(src))
	}
	return k
}

func (k *learnt) aggregate(n string) string {
	return "struct " + n + " {\n    " + text(k.aggregates[n]) + "\n};\n"
}

func sorted[V any](m map[string]V) []string {
	names := make([]string, 0, len(m))
	for n := range m {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

// parts splits l into its declarations. A function's body ends one without a ";"; body says that it was there.
func parts(l []token, each func(d []token, body bool)) {
	from := 0
	for i := 0; i < len(l); i++ {
		switch l[i].text {
		case "(", "[":
			if end := closing(l, i); end > i {
				i = end
			}
		case "{":
			end := closing(l, i)
			if end < 0 {
				return
			}
			d := l[from:i]
			if len(d) > 0 && (d[0].text == "typedef" || d[0].text == "class" || d[0].text == "enum" || tagged(d[0])) && !has(d, "(") {
				i = end
				continue
			}
			each(d, true)
			i, from = end, end+1
		case ";":
			each(l[from:i], false)
			from = i + 1
		case ":":
			if i > 0 && (l[i-1].text == "public" || l[i-1].text == "private" || l[i-1].text == "protected") {
				from = i + 1
			}
		}
	}
}

func has(d []token, s string) bool {
	for _, t := range d {
		if t.text == s {
			return true
		}
	}
	return false
}

func (k *learnt) read(l []token) {
	parts(l, func(d []token, body bool) {
		for len(d) > 0 && (d[0].text == `"C"` || d[0].text == "virtual" || d[0].text == "inline") {
			d = d[1:]
		}
		if len(d) < 2 {
			return
		}
		switch {
		case (d[0].text == "class" || tagged(d[0])) && d[len(d)-1].text == "}":
			k.structure(d)
		case d[0].text == "extern":
			if len(d) > 1 && d[1].text == `"C"` {
				d = append([]token{d[0]}, d[2:]...)
			}
			if has(d, "(") {
				k.function(d[1:], "", false)
				return
			}
			for i := len(d) - 1; i > 0; i-- {
				if d[i].kind == 'a' {
					k.externs[d[i].text] = text(d)
					return
				}
			}
		case has(d, "("):
			k.function(d, "", body)
		}
	})
}

// function learns the signature in d, a method of class or a free function.
func (k *learnt) function(d []token, class string, defined bool) {
	open := -1
	for i, t := range d {
		if t.text == "(" && i > 0 && d[i-1].kind == 'a' && addressed.MatchString(d[i-1].text) {
			open = i
			break
		}
	}
	if open < 1 {
		return
	}
	end := closing(d, open)
	if end < 0 {
		return
	}
	name, ret := d[open-1].text, d[:open-1]
	if n := len(ret); n >= 3 && ret[n-1].text == ":" && ret[n-2].text == ":" {
		class, ret = ret[n-3].text, ret[:n-3]
	} else if n >= 2 && ret[n-1].text == "::" {
		class, ret = ret[n-2].text, ret[:n-2]
	}
	static := has(ret, "static")
	var r []token
	for _, t := range ret {
		if t.text != "static" && t.text != "virtual" && t.text != "inline" && t.text != `"C"` {
			r = append(r, t)
		}
	}
	if len(r) == 0 || k.defined[name] && !defined {
		return
	}
	args := text(d[open+1 : end])
	p := text(r) + " " + name + "(" + args + ")"
	if class != "" && !static {
		if args == "void" {
			args = ""
		}
		if args != "" {
			args = ", " + args
		}
		p = text(r) + " __thiscall " + name + "(" + class + " * This" + args + ")"
	}
	k.protos[name], k.defined[name] = p, defined
}

// structure learns the data members of d and the methods it declares.
func (k *learnt) structure(d []token) {
	open := -1
	for i, t := range d {
		if t.text == "{" {
			open = i
			break
		}
	}
	if open < 2 {
		return
	}
	name := d[1].text
	var members []token
	parts(d[open+1:len(d)-1], func(m []token, body bool) {
		switch {
		case len(m) == 0:
		case has(m, "("):
			// a pointer to a function is a member
			if i := index(m, "("); i+1 < len(m) && (m[i+1].text == "*" || strings.HasPrefix(m[i+1].text, "__")) {
				members = append(append(members, m...), token{";", 's'})
				return
			}
			k.function(m, name, false)
		case m[0].text != "static" && m[0].text != "friend" && m[0].text != "typedef":
			members = append(append(members, m...), token{";", 's'})
		}
	})
	if len(members) > len(k.aggregates[name]) {
		k.aggregates[name] = members
	}
}

func index(d []token, s string) int {
	for i, t := range d {
		if t.text == s {
			return i
		}
	}
	return -1
}
