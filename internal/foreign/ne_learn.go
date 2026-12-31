package foreign

import (
	"maps"
	"regexp"
	"slices"
	"strings"
)

// Known16 is what a project's matched sources say of the program's names.
type Known16 struct {
	// Lines is the declaration of a name, the one most sources write.
	Lines map[string]string
	// Headers is the project header that declares a name; a draft includes it instead.
	Headers map[string]string
	// Types are the structure and union definitions of the sources, by tag.
	Types map[string]string
	// Named is the project header that defines a type name.
	Named map[string]string
}

var (
	comments16 = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	externLine = regexp.MustCompile(`(?m)^extern [^;{}]+;`)
	based      = regexp.MustCompile(`__based\(__segname\("\w+"\)\)`)
	declared   = regexp.MustCompile(`(\w+)\s*[\[(;]`)
	definition = regexp.MustCompile(`(?m)^((?:[A-Za-z_][\w \t*]*?)[ \t*](\w+)[ \t]*\([^;{)]*\))\s*\{`)
	structure  = regexp.MustCompile(`(?ms)^(?:struct|union) (\w+) \{[^{}]*\};`)
	tagged16   = regexp.MustCompile(`\b(?:struct|union) (\w+)`)
	typeName   = regexp.MustCompile(`(?m)^typedef [^\n]*?(?:\(\s*(?:__far |__pascal )*\*\s*(\w+)\)[^\n]*|\b(\w+));[ \t]*$`)
)

// Learn16 reads the declarations of matched sources and of the headers beside them, by file name. A based declaration is
// read as a far one, which the compiler of a draft and the released gate both accept.
func Learn16(sources map[string]string) Known16 {
	k := Known16{Lines: map[string]string{}, Headers: map[string]string{}, Types: map[string]string{}, Named: map[string]string{}}
	votes := map[string]map[string]int{}
	vote := func(name, line string) {
		if votes[name] == nil {
			votes[name] = map[string]int{}
		}
		votes[name][line]++
	}
	for _, file := range slices.Sorted(maps.Keys(sources)) {
		text16 := comments16.ReplaceAllString(sources[file], "")
		isHeader := strings.HasSuffix(file, ".h")
		if isHeader {
			for _, m := range typeName.FindAllStringSubmatch(text16, -1) {
				k.Named[m[1]+m[2]] = file
			}
		}
		for _, m := range structure.FindAllStringSubmatch(text16, -1) {
			if _, had := k.Types[m[1]]; !had && !isHeader {
				k.Types[m[1]] = m[0]
			}
		}
		for _, line := range externLine.FindAllString(text16, -1) {
			line = strings.Join(strings.Fields(based.ReplaceAllString(line, "__far")), " ")
			for _, one := range apart(line) {
				m := declared.FindStringSubmatch(one)
				if m == nil {
					continue
				}
				if isHeader {
					k.Headers[m[1]] = file
				} else {
					vote(m[1], one)
				}
			}
		}
		if isHeader {
			continue
		}
		for _, m := range definition.FindAllStringSubmatch(text16, -1) {
			if !strings.HasPrefix(m[1], "static ") {
				// What a function is defined as counts for more than what a caller says of it.
				for range len(sources) {
					vote(m[2], "extern "+strings.Join(strings.Fields(m[1]), " ")+";")
				}
			}
		}
	}
	for name, lines := range votes {
		best := ""
		for _, line := range slices.Sorted(maps.Keys(lines)) {
			if best == "" || lines[line] > lines[best] {
				best = line
			}
		}
		k.Lines[name] = best
	}
	return k
}

var several = regexp.MustCompile(`^(extern [\w ]+?) (\*?\s*\w+(?:\s*,\s*\*?\s*\w+)+);$`)

// apart is one declaration for each name of a declaration that has several.
func apart(line string) []string {
	m := several.FindStringSubmatch(line)
	if m == nil {
		return []string{line}
	}
	var out []string
	for _, name := range strings.Split(m[2], ",") {
		out = append(out, m[1]+" "+strings.TrimSpace(name)+";")
	}
	return out
}

// types returns the structure definitions a declaration needs.
func (k *Known16) types(line string) []string {
	var out []string
	for _, m := range tagged16.FindAllStringSubmatch(line, -1) {
		if d, ok := k.Types[m[1]]; ok {
			out = append(out, d)
		}
	}
	return out
}

// need adds the includes of the headers that define the type names a declaration uses.
func (k *Known16) need(line string, headers []string) []string {
	for _, w := range word.FindAllString(line, -1) {
		if h, ok := k.Named[w]; ok {
			if include := `#include "` + h + `"`; !slices.Contains(headers, include) {
				headers = append(headers, include)
			}
		}
	}
	return headers
}

// declare gives the draft's definition of a function the types that its callers declare for it. The draft's own parameter
// names stay. A declaration that takes another number of parameters, or says void of a body that returns a value, is not
// about this draft.
func (k *Known16) declare(head, self string) (string, bool) {
	line, ok := k.Lines[self]
	if !ok {
		return head, false
	}
	result, list, ok := strings.Cut(strings.TrimSuffix(strings.TrimPrefix(line, "extern "), ");"), self+"(")
	if !ok || strings.ContainsAny(list, "()") || strings.Contains(list, "...") {
		return head, false
	}
	result = strings.TrimSpace(result)
	found := regexp.MustCompile(`(?m)^(?:[A-Za-z_][\w \t*]*\n)?[^\n;(){}]*\b` + regexp.QuoteMeta(self) + `\(([^()\n]*)\)`).FindStringSubmatchIndex(head)
	if found == nil {
		return head, false
	}
	mine, theirs := split(head[found[2]:found[3]]), split(list)
	if len(mine) != len(theirs) || strings.Fields(result)[0] == "void" && returnsValue.MatchString(head) {
		return head, false
	}
	for i, t := range theirs {
		names := word.FindAllString(mine[i], -1)
		mine[i] = withName(t, names[len(names)-1])
	}
	params := strings.Join(mine, ", ")
	if len(mine) == 0 {
		params = "void"
	}
	return head[:found[0]] + result + " " + self + "(" + params + ")" + head[found[1]:], true
}

var (
	returnsValue = regexp.MustCompile(`\breturn\b\s*[^;\s]`)
	typeWords    = map[string]bool{"char": true, "int": true, "long": true, "short": true, "unsigned": true, "signed": true, "void": true}
)

// split is the parameters of a list, none for an empty one and for void.
func split(list string) []string {
	if list = strings.TrimSpace(list); list == "" || list == "void" {
		return nil
	}
	return strings.Split(list, ",")
}

// withName is a declared parameter under another name. The declaration may leave the name out.
func withName(declared, name string) string {
	declared = strings.TrimSpace(declared)
	at := word.FindAllStringIndex(declared, -1)
	if last := at[len(at)-1]; len(at) > 1 && last[1] == len(declared) && !typeWords[declared[last[0]:]] {
		before := strings.TrimSpace(declared[:last[0]])
		if !strings.HasSuffix(before, "struct") && !strings.HasSuffix(before, "union") && before != "unsigned" {
			declared = before
		}
	}
	if strings.HasSuffix(declared, "*") {
		return declared + name
	}
	return declared + " " + name
}
