package foreign

import (
	"regexp"
	"slices"
)

// written are the words of a type that need no declaration.
var written = map[string]bool{"int": true, "char": true, "short": true, "long": true, "float": true, "double": true,
	"void": true, "unsigned": true, "signed": true, "bool": true, "__int64": true, "wchar_t": true, "const": true,
	"volatile": true, "struct": true, "union": true, "class": true, "sizeof": true, "This": true, "FILE": true,
	anyFunction: true}

var (
	madeClass = regexp.MustCompile(`^V\d+_\d+$`)
	enumName  = regexp.MustCompile(`^e[A-Z][a-z]\w*$`)
)

// unnamedTypes declares each name that stands where a type does and that nothing declares: the name of a class or an
// enumeration that only the decompiler's program knows. A class is a byte, so that indexing and arithmetic on a pointer
// to it stay in bytes as the decompiler wrote them; an enumeration is a number.
func (h *Header) unnamedTypes(l []token, declared map[string]bool) []string {
	var out []string
	for i := 0; i+1 < len(l); i++ {
		t := l[i]
		if t.kind != 'a' || member(l, i) || l[i+1].text != "*" {
			continue
		}
		j := i + 1
		for j < len(l) && l[j].text == "*" {
			j++
		}
		before := ""
		if i > 0 {
			before = l[i-1].text
		}
		cast := before == "(" && j < len(l) && l[j].text == ")"
		atStart := (before == "" || before == "{" || before == ";" || before == "extern") && j+1 < len(l) && l[j].kind == 'a' &&
			(l[j+1].text == ";" || l[j+1].text == "[")
		parameter := (before == "(" || before == ",") && j+1 < len(l) && l[j].kind == 'a' && (l[j+1].text == "," || l[j+1].text == ")")
		if !cast && !atStart && !parameter {
			continue
		}
		n := t.text
		if declared[n] || written[n] || madeClass.MatchString(n) || h.aggregates[n] != nil || h.opaque[n] != "" || h.pointers[n] != nil ||
			h.alias[n] != nil || h.System != nil && h.System(n) || h.Family == "borland" && qualifier[n] {
			continue
		}
		line := "typedef char " + n + ";"
		if enumName.MatchString(n) {
			line = "typedef int " + n + ";"
		}
		out = append(out, line)
	}
	slices.Sort(out)
	return slices.Compact(out)
}
