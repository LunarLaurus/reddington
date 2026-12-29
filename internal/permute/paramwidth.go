package permute

import (
	"strings"

	"reddington/internal/csrc"
)

// paramWidth: one parameter is declared with another whole-number type, in the definition and in every declaration of the
// function in the file, a class's own included. A parameter still takes a whole stack slot, but Visual C++ 6 chooses which
// spare parameter slot holds a local by the parameter's width, so this moves a local that no statement order moves.
//
// The function's decorated name changes with it. A caller in another file declares the old type and has to be changed too.
func paramWidth(c *change) bool {
	fn := c.f.Func
	var at []int
	for i := range fn.Params {
		if plain(fn.Params[i].Type) {
			at = append(at, i)
		}
	}
	if len(at) == 0 {
		return false
	}
	n := at[c.r.Intn(len(at))]
	var others []string
	for _, t := range plainTypes {
		if t != fn.Params[n].Type {
			others = append(others, t)
		}
	}
	to := others[c.r.Intn(len(others))]
	fn.Params[n].Type = to

	class, name := "", fn.Name
	if i := strings.LastIndex(name, "::"); i >= 0 {
		class, name = name[:i], name[i+2:]
	}
	for _, it := range c.f.Items {
		switch {
		case class == "" && it.Kind == csrc.Proto && it.V.Name == fn.Name:
			it.Kind, it.Text = csrc.Raw, "" // the definition declares it
		case class != "" && it.Kind == csrc.Struct && strings.HasSuffix(it.Head, " "+class):
			for j := range it.Members {
				m := &it.Members[j]
				m.Raw = retypeParam(m.Raw, name, n, to)
			}
		case class != "" && it.Kind == csrc.Raw:
			it.Text = retypeParam(it.Text, name, n, to)
		}
	}
	return true
}

// typeWords are the words a whole-number type is made of, so any other last word of a parameter is its name.
var typeWords = map[string]bool{"int": true, "char": true, "short": true, "long": true, "unsigned": true, "signed": true}

// retypeParam returns text with parameter n of the declaration of name given the type to. Text that does not declare name
// comes back as it is, and so does a declaration whose parameter holds a comma or a parenthesis of its own.
func retypeParam(text, name string, n int, to string) string {
	i := strings.Index(text, " "+name+"(")
	if i < 0 {
		return text
	}
	open := i + len(name) + 2
	end := strings.IndexByte(text[open:], ')')
	if end < 0 || strings.ContainsRune(text[open:open+end], '(') {
		return text
	}
	params := strings.Split(text[open:open+end], ",")
	if n >= len(params) {
		return text
	}
	words := strings.Fields(params[n])
	if len(words) == 0 {
		return text
	}
	named := ""
	if last := words[len(words)-1]; len(words) > 1 && !typeWords[last] {
		named = " " + last
	}
	lead := params[n][:len(params[n])-len(strings.TrimLeft(params[n], " \t\n"))]
	params[n] = lead + to + named
	return text[:open] + strings.Join(params, ",") + text[open+end:]
}
