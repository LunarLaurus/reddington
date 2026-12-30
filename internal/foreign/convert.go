package foreign

import (
	"cmp"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"reddington/internal/csrc"
)

// Names gives the address that a name of the project stands for. Where that is not known it can be any that no other
// name has: the port finds the real one.
type Names struct {
	Function, Global func(name string) uint32
}

// leftover matches what a decompiler writes when it has no C for something.
var leftover = regexp.MustCompile(`^(CONCAT\d+|[SZ]EXT\d+|SUB\d+|S?CARRY\d*|SBORROW\d*|unaff_\w+|in_\w+|extraout\w*|halt_\w+|swi|LOCK|UNLOCK|stack0x\w+|func_0x\w+|NAN)$`)

// placed matches a name that a decompiler made of an address, but not that of a label.
var placed = regexp.MustCompile(`^_?(?:DAT|PTR\w*|s_\w+|u_\w+|UNK)_([0-9a-f]{8})$`)

var part = regexp.MustCompile(`^_(\d+)_([124])_$`)

// ramNamed matches the name a decompiler gives a global of which it knows the address, with a prefix for what it took
// it for; ramTypes are the C types those prefixes stand for.
var ramNamed = regexp.MustCompile(`^([a-z]{1,3})Ram([0-9a-f]{8})$`)

var ramTypes = map[string]string{"i": "int", "u": "unsigned int", "c": "char", "s": "short", "x": "int", "f": "float",
	"pc": "char *", "pi": "int *", "pu": "unsigned int *", "px": "int *", "ps": "short *"}

var library = map[string]string{}

func init() {
	for header, names := range map[string]string{
		"string.h": "strcpy strcat strcmp strlen memcpy memset memcmp memmove strncpy strncmp strchr strrchr strstr strpbrk strtok _strdup _stricmp memchr _strerror",
		"stdlib.h": "malloc free calloc realloc getenv strtol strtoul atoi qsort bsearch _fullpath _splitpath _makepath _itoa _ultoa abs",
		"stdio.h":  "fopen fclose fread fwrite fseek ftell fflush sprintf vsprintf printf fprintf vfprintf fputs fgets setvbuf _fsopen remove rename _fcloseall",
	} {
		for _, n := range strings.Fields(names) {
			library[n] = header
		}
	}
}

// File is one function of the project.
type File struct {
	Name string
	ret  []token
	args []token
	body []token // with its braces
	// Unwind is set where the function has local objects whose destructors need an exception frame: MSVC builds one
	// only with /GX.
	Unwind bool
	// globals are the types that the way the function uses its globals shows.
	globals map[string]string
	// Approximated is set by Source when what it wrote stands in for something the decompiler has no C for.
	Approximated bool
}

// NewFile finds the function in a source.
func NewFile(src string) (*File, error) {
	unwind := false
	if strings.Contains(src, "ExceptionList") {
		src, unwind = localObjects(src)
	}
	src, globals := prepare(src)
	l := lex(src)
	unreserve(l)
	for i, t := range l {
		if t.text != "(" || i < 2 || l[i-1].kind != 'a' {
			continue
		}
		end := closing(l, i)
		if end < 0 || end+1 >= len(l) || l[end+1].text != "{" {
			continue
		}
		last := closing(l, end+1)
		if last < 0 {
			break
		}
		return &File{Name: l[i-1].text, ret: l[:i-1], args: l[i+1 : end], body: l[end+1 : last+1], globals: globals, Unwind: unwind}, nil
	}
	return nil, fmt.Errorf("there is no function in it")
}

// Source is the function with all that it needs in front.
func (h *Header) Source(f *File, names Names) (*csrc.File, error) {
	own := &proto{}
	if p := h.protos[f.Name]; p != nil {
		own = p
	}
	mine := h.prototype(f.ret, f.args)
	if mine.this != "" && own.this != "" {
		mine.this = own.this
	}
	args := list(h.plain(f.args))
	locals := variables(args, f.body)
	source := f.body
	if h.Family == "msvc" && h.protos[f.Name] == nil { // what the project declares stands
		var ret string
		if source, ret = byteResult(resultType(mine.ret), source); ret != "" {
			for i, t := range mine.ret {
				if !strings.HasPrefix(t.text, "__") {
					mine.ret = append(lex(ret), mine.ret[i+1:]...)
					break
				}
			}
		}
	}
	if h.Family == "borland" {
		source = borlandTypes(source)
	}
	source, classes := virtualCalls(h.Family, source)
	source, imported, declaredByImport := h.imports(source)
	classes = append(imported, classes...)
	source = spelled(h.Family, composition(source))
	if h.Unknown {
		var standIns []string
		source, standIns, f.Approximated = declareUnknown(source, locals)
		for _, n := range standIns {
			classes = append(classes, "int "+n+"(...);")
		}
	}
	body, err := h.rewrite(source, locals)
	if err != nil {
		return nil, err
	}
	rename := func(l []token) { // C++ has one name for a variable or a type
		for i, t := range l {
			typed := i+1 < len(l) && l[i+1].text == "*" && (i+2 == len(l) || l[i+2].kind == 'a' && i > 0 && (l[i-1].text == ";" || l[i-1].text == "{") || l[i+2].text == ")" || l[i+2].text == "*")
			if t.kind == 'a' && !member(l, i) && locals[t.text] && (h.aggregates[t.text] != nil || h.opaque[t.text] != "") && !typed && (i+1 == len(l) || l[i+1].kind != 'a') {
				l[i].text += "_"
			}
		}
	}
	body = append([]token(nil), body...)
	rename(body)
	for i, a := range args {
		if n := len(a); n > 1 && (h.aggregates[a[n-1].text] != nil || h.opaque[a[n-1].text] != "") {
			args[i] = append(append([]token(nil), a[:n-1]...), token{a[n-1].text + "_", 'a'})
		}
	}
	for v := range locals {
		if h.aggregates[v] != nil || h.opaque[v] != "" {
			locals[v+"_"] = true
		}
	}
	if mine.this != "" {
		if len(args) == 0 {
			return nil, fmt.Errorf("a method without its object")
		}
		self := args[0][len(args[0])-1].text
		this := lex("this")
		if mine.this == "This" && len(args[0]) > 1 { // the class is made up, so the object keeps its own type
			this = append(append(lex("(("), args[0][:len(args[0])-1]...), lex(")this)")...)
		}
		var out []token
		changed := false
		for i, t := range body {
			changed = changed || t.text == self && t.kind == 'a' && !member(body, i) && i+1 < len(body) && (body[i+1].text == "=" || body[i+1].text == "++" || body[i+1].text == "--")
		}
		if changed { // it takes another object, so it is a variable
			out = append(append(append(out, body[0]), args[0]...), token{";", 's'})
			body = append([]token(nil), body[1:]...)
			at := 0
			for i := 0; i < len(body) && body[i].kind == 'a'; { // behind the declarations
				j := i
				for j < len(body) && body[j].text != ";" && body[j].text != "=" && body[j].text != "(" && body[j].text != "{" && body[j].text != ":" {
					j++
				}
				if j >= len(body) || body[j].text != ";" || j-i < 2 {
					break
				}
				i = j + 1
				at = i
			}
			set := append(append([]token{{self, 'a'}, {"=", 's'}, {"(", 's'}}, args[0][:len(args[0])-1]...), lex(")this;")...)
			body = append(append(body[:at:at], set...), body[at:]...)
			self = ""
		}
		for i, t := range body {
			if t.text == self && t.kind == 'a' && !member(body, i) {
				out = append(out, this...)
			} else {
				out = append(out, t)
			}
		}
		body, args = out, args[1:]
	}
	body = untypedCalls(h.values(h.methods(body, locals), locals), args)
	return h.assemble(f, mine, args, body, locals, names, classes, declaredByImport)
}

// variables are the names of a function's parameters and of what it declares at its start.
func variables(args [][]token, body []token) map[string]bool {
	out := map[string]bool{}
	for _, a := range args {
		if n := len(a); n > 1 && a[n-1].kind == 'a' {
			out[a[n-1].text] = true
		}
	}
	for i := 1; i < len(body) && body[i].kind == 'a'; {
		j, plain := i, true
		for j < len(body) && body[j].text != ";" {
			plain = plain && body[j].text != "(" && body[j].text != "=" && body[j].text != "{" && body[j].text != ":"
			j++
		}
		if !plain || j-i < 2 {
			break
		}
		for k := i + 1; k < j; k++ {
			if body[k].kind == 'a' && (body[k+1].text == ";" || body[k+1].text == "[" || body[k+1].text == ",") {
				out[body[k].text] = true
			}
		}
		i = j + 1
	}
	return out
}

// rewrite turns what only a decompiler writes into C.
func (h *Header) rewrite(l []token, locals map[string]bool) ([]token, error) {
	var out []token
	for i := 0; i < len(l); i++ {
		t := l[i]
		if t.kind != 'a' {
			if t.text == `'\0'` {
				t = token{"0", '0'}
			}
			out = append(out, t)
			continue
		}
		if m := part.FindStringSubmatch(t.text); m != nil && len(out) > 1 && out[len(out)-1].text == "." {
			from := postfix(out[:len(out)-1])
			if from < 0 {
				return nil, fmt.Errorf("a part of something that has no address")
			}
			value := append([]token(nil), out[from:len(out)-1]...)
			ty := map[string]string{"1": "unsigned char", "2": "unsigned short", "4": "int"}[m[2]]
			out = append(append(out[:from:from], lex("(*("+ty+"*)((char*)&")...), value...)
			out = append(out, lex("+"+m[1]+"))")...)
			continue
		}
		if member(l, i) {
			out = append(out, t)
			continue
		}
		if (t.text == "SUB41" || t.text == "SUB42") && i+1 < len(l) {
			end := closing(l, i+1)
			if a := list(l[i+2 : max(end, i+2)]); end > 0 && len(a) == 2 && text(a[1]) == "0" {
				ty := map[string]string{"SUB41": "char", "SUB42": "short"}[t.text]
				in, err := h.rewrite(a[0], locals)
				if err != nil {
					return nil, err
				}
				out = append(append(append(out, lex("(("+ty+")(")...), in...), lex("))")...)
				i = end
				continue
			}
		}
		if s, ok := strings.CutPrefix(t.text, "func_0x"); ok && len(s) == 8 {
			t.text = "FUN_" + s
		} else if m := ramNamed.FindStringSubmatch(t.text); m != nil {
			t.text = "g_" + m[2]
			if kind := ramTypes[m[1]]; kind != "" && h.globals[t.text] == nil { // the prefix says what it was taken for
				h.globals[t.text] = lex("extern " + kind + " " + t.text)
			}
		}
		if leftover.MatchString(t.text) && (!h.Unknown || !locals[t.text]) {
			return nil, fmt.Errorf("the decompiler's %s has no C", strings.TrimRight(t.text, "0123456789abcdef"))
		}
		if m := placed.FindStringSubmatch(t.text); m != nil {
			t.text = "g_" + m[1]
		} else if v, ok := h.enums[t.text]; ok {
			t = token{v, '0'}
		} else if t.text == "true" {
			t = token{"1", '0'}
		} else if t.text == "false" {
			t = token{"0", '0'}
		} else if s, ok := strings.CutPrefix(t.text, "builtin_"); ok {
			t.text = s
		}
		out = append(out, t)
	}
	return h.plainBut(out, locals), nil
}

// postfix is where the expression that ends l begins: a name with its members, indexes and brackets.
func postfix(l []token) int {
	for i := len(l) - 1; i >= 0; i-- {
		switch {
		case l[i].text == "]" || l[i].text == ")":
			depth, j := 0, i
			for ; j >= 0; j-- {
				if l[j].text == "]" || l[j].text == ")" {
					depth++
				} else if l[j].text == "[" || l[j].text == "(" {
					if depth--; depth == 0 {
						break
					}
				}
			}
			if j < 0 {
				return -1
			}
			if l[i].text == ")" && (j == 0 || l[j-1].kind != 'a') {
				return j
			}
			i = j
		case l[i].kind == 'a':
			if !member(l, i) {
				return i
			}
			i--
		default:
			return -1
		}
	}
	return -1
}

// methods writes the calls of __thiscall functions as calls of methods.
func (h *Header) methods(l []token, locals map[string]bool) []token {
	var out []token
	for i := 0; i < len(l); i++ {
		p := h.protos[l[i].text]
		if l[i].kind == 'a' && p != nil && p.this != "" && !member(l, i) && !locals[l[i].text] && i+1 < len(l) && l[i+1].text == "(" {
			if end := closing(l, i+1); end > 0 {
				if a := list(l[i+2 : end]); len(a) > 0 {
					out = append(append(out, lex("(("+p.this+"*)(")...), h.methods(a[0], locals)...)
					out = append(append(out, lex("))->")...), l[i], l[i+1])
					for k, x := range a[1:] {
						if k > 0 {
							out = append(out, token{",", 's'})
						}
						out = append(out, h.methods(x, locals)...)
					}
					out = append(out, l[end])
					i = end
					continue
				}
			}
		}
		out = append(out, l[i])
	}
	return out
}

// values gives a function that is not called, but handed on, the type of a pointer to any function.
func (h *Header) values(l []token, locals map[string]bool) []token {
	var out []token
	for i, t := range l {
		if p := h.protos[t.text]; t.kind == 'a' && p != nil && p.this == "" && !locals[t.text] && !member(l, i) && i+1 < len(l) && l[i+1].text != "(" && l[i+1].text != ":" {
			if n := len(out); n > 1 && out[n-1].text == "&" && out[n-2].kind == 's' && out[n-2].text != ")" && out[n-2].text != "]" {
				out = out[:n-1]
			}
			if n := len(out); n == 0 || out[n-1].text != "goto" {
				out = append(out, lex("("+anyFunction+")")...)
			}
		}
		out = append(out, t)
	}
	return out
}

// untypedCalls gives a "void *" that is called the type of a pointer to a function.
func untypedCalls(l []token, args [][]token) []token {
	untyped := map[string]bool{}
	for _, d := range append([][]token{l}, args...) {
		for i := 0; i+2 < len(d); i++ {
			if d[i].text == "void" && d[i+1].text == "*" && d[i+2].kind == 'a' {
				untyped[d[i+2].text] = true
			}
		}
	}
	var out []token
	for i, t := range l {
		if untyped[t.text] && i > 1 && i+2 < len(l) && l[i-1].text == "*" && l[i-2].text == "(" && l[i+1].text == ")" && l[i+2].text == "(" {
			out = append(out, lex("("+anyFunction+")")...)
		}
		out = append(out, t)
	}
	return out
}

func (p *proto) declare(name string) string {
	var a []string
	for _, x := range p.params {
		a = append(a, text(x))
	}
	return text(p.ret) + " " + name + "(" + strings.Join(a, ", ") + ");"
}

// needs collects the declarations of the types that a function names.
type needs struct {
	h       *Header
	members map[string]bool // the names of all members that the function uses
	done    map[string]bool
	named   map[string]bool
	order   []string
}

// want asks for the types in l: whole where a value of the type stands, or where the function uses one of its members.
func (n *needs) want(l []token) {
	for i, t := range l {
		if t.kind != 'a' || member(l, i) {
			continue
		}
		if p := n.h.pointers[t.text]; p != nil && !n.done[t.text] {
			n.done[t.text] = true
			n.want(p)
			n.order = append(n.order, t.text)
			continue
		}
		if n.h.opaque[t.text] != "" {
			n.named[t.text] = true
		}
		if n.h.aggregates[t.text] != nil {
			n.typed(t.text, i+1 < len(l) && l[i+1].text != "*" && l[i+1].text != "::")
		}
	}
}

func (n *needs) typed(name string, whole bool) {
	n.named[name] = true
	if n.done[name] {
		return
	}
	body := n.h.aggregates[name].body
	for i, t := range body {
		whole = whole || t.kind == 'a' && n.members[t.text] && i+1 < len(body) && (body[i+1].text == ";" || body[i+1].text == "[" || body[i+1].text == ":" || body[i+1].text == ")")
	}
	if !whole {
		return
	}
	n.done[name] = true
	n.want(n.h.plain(body))
	n.order = append(n.order, name)
}

func flatten(l [][]token) []token {
	var out []token
	for _, x := range l {
		out = append(out, x...)
	}
	return out
}

// usesFunctions reports whether a structure that is declared has a pointer to a function of an unknown type.
func (n *needs) usesFunctions() bool {
	for _, t := range n.order {
		if a := n.h.aggregates[t]; a != nil && strings.Contains(text(n.h.plain(a.body)), anyFunction) {
			return true
		}
	}
	return false
}

func (h *Header) assemble(f *File, mine *proto, args [][]token, body []token, locals map[string]bool, names Names, classes []string, declared map[string]bool) (*csrc.File, error) {
	used := words(body)
	n := &needs{h: h, members: map[string]bool{}, done: map[string]bool{}, named: map[string]bool{}}
	for i, t := range body {
		if t.kind == 'a' && member(body, i) {
			n.members[t.text] = true
		}
	}
	var sorted []string
	for w := range used {
		sorted = append(sorted, w)
	}
	for w := range n.members { // methods
		if p := h.protos[w]; p != nil && p.this != "" {
			sorted = append(sorted, w)
		}
	}
	sort.Strings(sorted)
	spelled := map[string]string{f.Name: fmt.Sprintf("fn_%08x", names.Function(f.Name))}
	includes := map[string]bool{}
	methods := map[string][]string{}
	var decls strings.Builder
	if mine.this != "" {
		methods[mine.this] = append(methods[mine.this], mine.declare(f.Name))
	}
	for i, w := range sorted {
		if i > 0 && sorted[i-1] == w || w == f.Name || locals[w] {
			continue
		}
		p := h.protos[w]
		if p != nil && h.Family == "borland" && resultType(p.ret) == "void" && valueUsed(body, w) {
			p = p.returningInt()
		}
		switch {
		case library[w] != "":
			includes[library[w]] = true
		case p != nil:
			spelled[w] = fmt.Sprintf("fn_%08x", names.Function(w))
			for _, a := range p.params {
				n.want(a)
			}
			n.want(p.ret)
			if p.this != "" {
				methods[p.this] = append(methods[p.this], p.declare(w))
			} else {
				decls.WriteString(p.declare(w) + "\n")
			}
		case callee.MatchString(w): // no head says how it is called
			spelled[w] = fmt.Sprintf("fn_%08x", names.Function(w))
			decls.WriteString("int " + w + "(...);\n")
		case h.globals[w] != nil:
			spelled[w] = fmt.Sprintf("g_%08x", names.Global(w))
			n.want(h.globals[w])
			decls.WriteString(text(h.globals[w]) + ";\n")
		case strings.HasPrefix(w, "g_") && !placedGlobal.MatchString(w): // the header does not say what it is
			spelled[w] = fmt.Sprintf("g_%08x", names.Global(w))
			array := ""
			for k, t := range body {
				if t.text == w && k+1 < len(body) && body[k+1].text == "[" {
					array = "[]"
				}
			}
			decls.WriteString("extern int " + w + array + ";\n")
		case placedGlobal.MatchString(w):
			decls.WriteString("extern " + cmp.Or(f.globals[w], "int") + " " + w + ";\n")
		}
	}
	for t := range methods {
		if h.aggregates[t] != nil {
			n.typed(t, true)
		}
	}
	for _, a := range args {
		n.want(a)
	}
	n.want(mine.ret)
	n.want(body)
	var b strings.Builder
	var named []string
	for t := range n.named {
		named = append(named, t)
	}
	sort.Strings(named)
	for _, t := range named {
		if t == "FILE" && includes["stdio.h"] {
			continue
		}
		kind := h.opaque[t]
		if a := h.aggregates[t]; a != nil {
			kind = a.kind
		}
		b.WriteString(kind + " " + t + ";\n")
	}
	if strings.Contains(text(body)+decls.String()+text(append(flatten(args), mine.ret...)), anyFunction) || n.usesFunctions() {
		b.WriteString("typedef int (__cdecl *" + anyFunction + ")(...);\n")
	}
	if m := methods["This"]; m != nil {
		b.WriteString("struct This { " + strings.Join(m, " ") + " };\n")
	}
	for _, t := range n.order {
		if p := h.pointers[t]; p != nil {
			b.WriteString("typedef " + text(h.plain(p)) + ";\n")
			continue
		}
		if t == "FILE" && includes["stdio.h"] {
			continue
		}
		a := h.aggregates[t]
		inside := text(h.plain(a.body))
		if len(a.body) == 0 {
			inside = "char empty;"
		}
		b.WriteString(a.kind + " " + t + " { " + inside + strings.Join(methods[t], " ") + " };\n")
	}
	var params []string
	for _, a := range args {
		params = append(params, text(a))
	}
	typed := lex(strings.Join(classes, " ") + decls.String() + text(mine.ret) + " f(" + strings.Join(params, ", ") + ")" + text(body))
	for _, c := range append(h.unnamedTypes(typed, declared), classes...) {
		b.WriteString(c + "\n")
	}
	b.WriteString(decls.String())
	b.WriteString(text(mine.ret) + " ")
	if mine.this != "" {
		b.WriteString(mine.this + "::")
	}
	if len(params) == 0 {
		params = []string{"void"}
	}
	b.WriteString(f.Name + "(" + strings.Join(params, ", ") + ")\n" + text(body))
	// The names become addresses at the end, where no member has one of them.
	l := lex(b.String())
	head := ""
	for _, k := range []string{"stdio.h", "stdlib.h", "string.h"} {
		if includes[k] {
			head += "#include <" + k + ">\n"
		}
	}
	for i := range l {
		s := spelled[l[i].text]
		if l[i].kind != 'a' || s == "" {
			continue
		}
		p := h.protos[l[i].text]
		if member(l, i) && (l[i].text != f.Name || mine.this == "") && (p == nil || p.this == "") {
			continue
		}
		if i+1 < len(l) && l[i+1].text == ";" && i > 0 && l[i-1].kind == 'a' && strings.HasPrefix(s, "fn_") && !callsOnly[l[i-1].text] {
			continue // a member of the same name
		}
		l[i].text = s
	}
	out, err := csrc.Parse(head + text(l))
	if err != nil {
		return nil, err
	}
	out.Convert()
	return out, nil
}

var callsOnly = map[string]bool{"return": true, "else": true}

var placedGlobal = regexp.MustCompile(`^g_[0-9a-f]{8}$`)
