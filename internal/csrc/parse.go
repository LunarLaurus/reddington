package csrc

import (
	"fmt"
	"regexp"
	"strings"
)

type token struct {
	text       string
	start, end int
	kind       byte // 'n' a name, '0' a literal, 'p' punctuation, 0 the end
}

var tokenRE = regexp.MustCompile(`^(?:([A-Za-z_]\w*)|(0[xX][0-9a-fA-F]+[uUlL]*|\d+\.\d*(?:[eE][-+]?\d+)?[fFlL]?|\.\d+[fFlL]?|\d+[eE][-+]?\d+[fFlL]?|\d+[uUlL]*|"(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*')|(<<=|>>=|->\*|\.\*|\.\.\.|->|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|::|[-+*/%&|^~!<>=?:;,.(){}\[\]]))`)

// types are the words a type can start with. A file adds the names it declares.
var types = map[string]bool{"void": true, "char": true, "short": true, "int": true, "long": true, "float": true, "double": true,
	"unsigned": true, "signed": true, "const": true, "volatile": true, "struct": true, "union": true, "enum": true,
	"__int64": true, "wchar_t": true, "__far": true, "__near": true, "__huge": true, "size_t": true, "bool": true, "class": true}

var conventions = map[string]bool{"__cdecl": true, "__stdcall": true, "__fastcall": true, "__thiscall": true,
	"_cdecl": true, "_stdcall": true, "_fastcall": true, "__pascal": true}

var storage = map[string]bool{"extern": true, "static": true, "inline": true, "__inline": true, "__forceinline": true, "virtual": true}

type parser struct {
	src   string
	toks  []token
	at    int
	types map[string]bool
}

// parseError carries a fault out of the recursive descent; Parse turns it into an error.
type parseError struct{ msg string }

func (p *parser) fail(format string, args ...any) {
	line := 1 + strings.Count(p.src[:min(p.cur().start, len(p.src))], "\n")
	panic(parseError{fmt.Sprintf("line %d: %s", line, fmt.Sprintf(format, args...))})
}

// Parse reads a source file that holds exactly one function.
func Parse(src string) (*File, error) { return ParseWith(src, nil) }

// ParseWith is Parse for a source that includes headers: known are the type names those headers define.
func ParseWith(src string, known []string) (f *File, err error) {
	defer func() {
		if r := recover(); r != nil {
			f = nil
			switch fault := r.(type) {
			case parseError:
				err = fmt.Errorf("source not understood: %s", fault.msg)
			default:
				panic(r)
			}
		}
	}()
	p := &parser{src: src, types: map[string]bool{}}
	for k := range types {
		p.types[k] = true
	}
	for _, k := range known {
		p.types[k] = true
	}
	f = &File{Known: known}
	f.Lead = p.lex()
	p.headerTypes()
	for p.cur().kind != 0 {
		p.item(f)
	}
	if f.Func == nil {
		p.fail("no function")
	}
	return f, nil
}

// lex splits the source into tokens. Comments are dropped, except whole comment lines before the first token.
func (p *parser) lex() []string {
	var lead []string
	s, i := p.src, 0
	add := func(text string, kind byte) {
		p.toks = append(p.toks, token{text, i, i + len(text), kind})
		i += len(text)
	}
	for i < len(s) {
		switch {
		case strings.ContainsRune(" \t\r\n", rune(s[i])):
			i++
		case strings.HasPrefix(s[i:], "//"):
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				end = len(s) - i
			}
			if len(p.toks) == 0 {
				lead = append(lead, strings.TrimRight(s[i:i+end], "\r"))
			}
			i += end
		case strings.HasPrefix(s[i:], "/*"):
			end := strings.Index(s[i:], "*/")
			if end < 0 {
				p.at = len(p.toks)
				p.toks = append(p.toks, token{"", i, i, 0})
				p.fail("a comment without an end")
			}
			i += end + 2
		case s[i] == '#':
			end := strings.IndexByte(s[i:], '\n')
			if end < 0 {
				end = len(s) - i
			}
			add(strings.TrimRight(s[i:i+end], "\r"), '#')
		default:
			m := tokenRE.FindStringSubmatch(s[i:])
			switch {
			case m == nil:
				p.at = len(p.toks)
				p.toks = append(p.toks, token{"", i, i, 0})
				p.fail("character %q", s[i])
			case m[1] != "":
				add(m[1], 'n')
			case m[2] != "":
				add(m[2], '0')
			default:
				add(m[3], 'p')
			}
		}
	}
	p.toks = append(p.toks, token{"", len(s), len(s), 0})
	return lead
}

// castsPointer reports "(Name *)" and "(Name **)" at token i: nothing but a type stands so in an expression.
func (p *parser) castsPointer(i int) bool {
	if i == 0 || p.toks[i-1].text != "(" {
		return false
	}
	j := i + 1
	for j < len(p.toks) && p.toks[j].text == "*" {
		j++
	}
	return j > i+1 && j < len(p.toks) && p.toks[j].text == ")"
}

// headerTypes finds the types that an included header defines, which nothing in the file declares: a name with another name
// right behind it, one that a pointer is cast to, and the common ones a pointer is declared with.
func (p *parser) headerTypes() {
	for i := 0; i+1 < len(p.toks); i++ {
		a, b := p.toks[i], p.toks[i+1]
		if a.kind != 'n' || p.types[a.text] || storage[a.text] || conventions[a.text] || statementWords[a.text] {
			continue
		}
		if b.kind == 'n' && !statementWords[b.text] || headerPointers[a.text] || p.castsPointer(i) {
			p.types[a.text] = true
		}
	}
}

// statementWords are the words that are no type and no variable.
var statementWords = map[string]bool{"if": true, "else": true, "while": true, "do": true, "for": true, "switch": true,
	"case": true, "default": true, "return": true, "goto": true, "break": true, "continue": true, "sizeof": true,
	"typedef": true, "register": true, "new": true, "delete": true, "operator": true, "throw": true, "try": true, "catch": true,
	"public": true, "private": true, "protected": true, "friend": true, "using": true, "namespace": true, "template": true,
	"__asm": true, "_asm": true, "asm": true, "__declspec": true}

// headerPointers are header types that sources often use only with a star behind them.
var headerPointers = map[string]bool{"FILE": true, "va_list": true, "BOOL": true, "BYTE": true, "WORD": true, "DWORD": true,
	"UINT": true, "LONG": true, "HANDLE": true, "HWND": true, "LPSTR": true, "LPCSTR": true, "LPVOID": true, "WCHAR": true,
	"FILETIME": true, "time_t": true, "ATOM": true, "BITMAPINFO": true, "BITMAPINFOHEADER": true, "DEVMODEA": true, "HHOOK": true,
	"MSG": true, "PAINTSTRUCT": true, "POINT": true, "RECT": true, "SIZE": true, "WNDCLASSA": true}

func (p *parser) cur() token { return p.toks[min(p.at, len(p.toks)-1)] }
func (p *parser) peek(n int) token {
	return p.toks[min(p.at+n, len(p.toks)-1)]
}
func (p *parser) is(text string) bool { return p.cur().text == text && p.cur().kind != '0' }
func (p *parser) accept(text string) bool {
	if p.is(text) {
		p.at++
		return true
	}
	return false
}
func (p *parser) want(text string) {
	if !p.accept(text) {
		p.fail("%q where %q belongs", p.cur().text, text)
	}
}
func (p *parser) name() string {
	t := p.cur()
	if t.kind != 'n' {
		p.fail("%q where a name belongs", t.text)
	}
	p.at++
	return t.text
}

// item reads one declaration, or the function.
func (p *parser) item(f *File) {
	start := p.at
	if p.cur().kind == '#' {
		if f.Func != nil {
			p.fail("a preprocessor line behind the function")
		}
		f.Items = append(f.Items, &Item{Kind: Raw, Text: p.cur().text})
		p.at++
		return
	}
	// Find where the declaration ends, and whether it has a body.
	depth, end, body := 0, -1, -1
	for i := p.at; p.toks[i].kind != 0; i++ {
		t := p.toks[i]
		if t.kind == '#' {
			p.at = i
			p.fail("a preprocessor line inside a declaration")
		}
		if t.kind != 'p' {
			continue
		}
		switch t.text {
		case "{":
			if depth == 0 && body < 0 {
				body = i
			}
			depth++
		case "(", "[":
			depth++
		case "}", ")", "]":
			depth--
			if t.text == "}" && depth == 0 && body > 0 && p.toks[body-1].text == ")" {
				end = i
			}
		case ";":
			if depth == 0 {
				end = i
			}
		}
		if end >= 0 {
			break
		}
	}
	if end < 0 {
		p.fail("a declaration without an end")
	}
	switch first := p.cur().text; {
	// An inline helper of the function asked for is kept as written.
	case body > 0 && p.toks[body-1].text == ")" && (p.inlineHelper(start, body) || p.helper(end)):
		f.Items = append(f.Items, &Item{Kind: Raw, Text: p.src[p.toks[start].start:p.toks[end].end]})
	case body > 0 && p.toks[body-1].text == ")":
		if f.Func != nil {
			p.fail("a second function")
		}
		f.Func = p.function()
		return
	case (first == "struct" || first == "class" || first == "union") && body >= 0 && p.toks[end-1].text == "}":
		p.at++
		if p.cur().text == "__declspec" && p.peek(1).text == "(" && p.peek(2).text == "dllimport" && p.peek(3).text == ")" {
			p.at += 4 // struct __declspec(dllimport) Name
		}
		p.types[p.cur().text] = true
		if p.methods(body, end) { // its members are not data alone: kept as written
			f.Items = append(f.Items, &Item{Kind: Raw, Text: p.src[p.toks[start].start:p.toks[end].end]})
		} else {
			f.Items = append(f.Items, p.structure(start, body, end))
		}
	case (first == "struct" || first == "class" || first == "union") && end == p.at+2:
		p.types[p.toks[end-1].text] = true
		f.Items = append(f.Items, &Item{Kind: Raw, Text: p.src[p.toks[start].start:p.toks[end].end]})
	case first == "typedef":
		name := end - 1
		for i := start; i+2 < end; i++ { // a pointer to a function has its name in the middle
			if p.toks[i].text == "*" && p.toks[i+2].text == ")" && (p.toks[i-1].text == "(" || conventions[p.toks[i-1].text]) {
				name = i + 1
				break
			}
		}
		p.types[p.toks[name].text] = true
		f.Items = append(f.Items, &Item{Kind: Raw, Text: p.src[p.toks[start].start:p.toks[end].end]})
	default:
		f.Items = append(f.Items, p.plain(start, end))
	}
	p.at = end + 1
}

// inlineHelper reports a "static __inline" function: a helper of the one function the file is about.
func (p *parser) inlineHelper(start, body int) bool {
	static, inline := false, false
	for _, t := range p.toks[start:body] {
		static = static || t.text == "static"
		inline = inline || t.text == "__inline"
	}
	return static && inline
}

// helper says whether the function that begins here and ends at end is a C++ "inline" one with another function body
// behind it. The C spelling __inline is a helper only when it is static too (inlineHelper).
func (p *parser) helper(end int) bool {
	inline := false
	for i := p.at; storage[p.toks[i].text]; i++ {
		inline = inline || p.toks[i].text == "inline"
	}
	if !inline {
		return false
	}
	for i := end + 1; i+1 < len(p.toks); i++ {
		if p.toks[i].text == ")" && p.toks[i+1].text == "{" {
			return true
		}
	}
	return false
}

// methods says whether the structure between body and end holds a function with its body: a brace behind the parameters,
// or behind the `const` that follows them.
func (p *parser) methods(body, end int) bool {
	for i := body + 1; i+1 < end; i++ {
		if (p.toks[i].text == ")" || p.toks[i].text == "const") && p.toks[i+1].text == "{" {
			return true
		}
	}
	return false
}

// plain is a global or a prototype; whatever does not have that shape is kept as written.
func (p *parser) plain(start, end int) *Item {
	raw := &Item{Kind: Raw, Text: p.src[p.toks[start].start:p.toks[end].end]}
	i := start
	for i < end {
		t := p.toks[i]
		if storage[t.text] {
			i++
			if t.text == "extern" && p.toks[i].kind == '0' {
				i++
			}
			continue
		}
		if t.text == "__declspec" && p.toks[i+1].text == "(" {
			i += 4
			continue
		}
		break
	}
	if i >= end || !p.isType(p.toks[i]) {
		return raw
	}
	head := p.src[p.toks[start].start:p.toks[i].start]
	p.at = i
	ty := p.typeName(false)
	conv := ""
	if p.at < end && conventions[p.cur().text] {
		conv = p.name()
	}
	if p.at >= end || p.cur().kind != 'n' {
		return raw
	}
	name := p.name()
	rest := p.src[p.toks[p.at-1].end:p.toks[end].end]
	switch {
	case p.is("("):
		return &Item{Kind: Proto, Head: head, Ret: ty, Conv: conv, V: Var{Name: name}, Text: rest}
	case conv == "" && (p.is(";") || p.is("[")):
		return &Item{Kind: Global, Head: head, V: Var{Type: ty, Name: name, Suffix: strings.TrimSuffix(rest, ";")}}
	}
	return raw
}

// structure reads the members of a structure whose braces are at body and end-1.
func (p *parser) structure(start, body, end int) *Item {
	it := &Item{Kind: Struct, Head: strings.TrimSpace(p.src[p.toks[start].start:p.toks[body].start])}
	p.at = body + 1
	for p.at < end-1 {
		first, depth := p.at, 0
		last := first
		for ; last < end-1 && (depth > 0 || p.toks[last].text != ";"); last++ {
			switch p.toks[last].text {
			case "(", "[", "{":
				depth++
			case ")", "]", "}":
				depth--
			}
		}
		if last >= end-1 {
			p.fail("a member without an end")
		}
		m := Var{Raw: p.src[p.toks[first].start:p.toks[last].start]}
		if p.isType(p.cur()) {
			ty := p.typeName(false)
			if p.cur().kind == 'n' && !conventions[p.cur().text] {
				name := p.name()
				if p.is(";") || p.is("[") || p.is(":") {
					suffix := p.src[p.toks[p.at-1].end:p.toks[last].start]
					if !strings.Contains(suffix, ",") {
						m = Var{Type: ty, Name: name, Suffix: suffix}
					}
				}
			}
		}
		it.Members = append(it.Members, m)
		p.at = last + 1
	}
	return it
}

// usesAValue reports the signs that follow a value and never a type's name: a variable may have the name of a struct tag.
func usesAValue(next string) bool {
	switch next {
	case "->", ".", "[", "=", "==", "!=", "<", "<=", ">", ">=", "+", "/", "%", "?", "&&", "||", "|", "^":
		return true
	}
	return false
}

func (p *parser) isType(t token) bool { return t.kind == 'n' && p.types[t.text] }

// typeName reads a type with its stars, and in a cast or a parameter also a pointer to a function.
func (p *parser) typeName(pointerToFunction bool) string {
	var words []string
	named := false
	for {
		t := p.cur()
		if t.kind != 'n' || conventions[t.text] || !p.types[t.text] {
			if len(words) > 0 && !named && t.kind == 'n' && isTag(words[len(words)-1]) {
				words, named = append(words, t.text), true
				p.at++
				continue
			}
			break
		}
		if named && !isQualifier(t.text) && !arithmetic(t.text) {
			break
		}
		if !isQualifier(t.text) && !isTag(t.text) {
			named = true
		}
		words = append(words, t.text)
		p.at++
	}
	if len(words) == 0 {
		p.fail("%q where a type belongs", p.cur().text)
	}
	ty, stars := strings.Join(words, " "), ""
	for p.is("*") || p.is("const") && stars != "" || p.is("&") || isDistance(p.cur().text) {
		stars += p.cur().text
		p.at++
	}
	if stars != "" {
		ty += " " + stars
	}
	if pointerToFunction && p.is("(") {
		from := p.at
		p.at++
		conv := ""
		for conventions[p.cur().text] || isDistance(p.cur().text) {
			conv += p.name() + " "
		}
		if !p.accept("*") {
			p.at = from
			return ty
		}
		if !p.is(")") { // a named one is a parameter; the caller does not take it
			p.at = from
			return ty
		}
		p.at++
		open := p.at
		p.want("(")
		for depth := 1; depth > 0; p.at++ {
			switch {
			case p.cur().kind == 0:
				p.fail("a type without an end")
			case p.is("("):
				depth++
			case p.is(")"):
				depth--
			}
		}
		return ty + " (" + conv + "*)" + p.src[p.toks[open].start:p.toks[p.at-1].end]
	}
	return ty
}

func isTag(w string) bool       { return w == "struct" || w == "union" || w == "enum" || w == "class" }
func isQualifier(w string) bool { return w == "const" || w == "volatile" || isDistance(w) }

// isDistance reports the words of a 16-bit compiler that say how far away something is.
func isDistance(w string) bool {
	switch w {
	case "__far", "__near", "__huge":
		return true
	}
	return false
}
func arithmetic(w string) bool {
	switch w {
	case "char", "short", "int", "long", "double", "unsigned", "signed", "__int64":
		return true
	}
	return false
}

func (p *parser) function() *Func {
	fn := &Func{}
	start := p.at
	for storage[p.cur().text] {
		p.at++
		if p.cur().kind == '0' {
			p.at++
		}
	}
	fn.Head = p.src[p.toks[start].start:p.toks[p.at].start]
	if !p.isType(p.cur()) || p.peek(1).text != "::" {
		fn.Ret = p.typeName(false)
	}
	if conventions[p.cur().text] {
		fn.Conv = p.name()
	}
	fn.Name = p.name()
	for p.accept("::") {
		fn.Name += "::"
		if p.accept("~") {
			fn.Name += "~"
		}
		fn.Name += p.name()
	}
	p.want("(")
	if p.is("void") && p.peek(1).text == ")" {
		p.at++
	}
	for !p.accept(")") {
		if len(fn.Params) > 0 {
			p.want(",")
		}
		if p.is("...") {
			p.at++
			fn.Params = append(fn.Params, Var{Raw: "..."})
			continue
		}
		v := Var{Type: p.typeName(false)}
		if p.is("(") {
			p.fail("a parameter that is a pointer to a function")
		}
		if p.cur().kind == 'n' {
			v.Name = p.name()
		}
		if p.is("[") {
			from := p.at
			for !p.is(",") && !p.is(")") {
				p.at++
			}
			v.Suffix = p.src[p.toks[from].start:p.toks[p.at-1].end]
		}
		fn.Params = append(fn.Params, v)
	}
	p.want("{")
	fn.Body = p.list()
	return fn
}

// list reads statements up to the closing brace, which it takes.
func (p *parser) list() []*Stmt {
	out := []*Stmt{}
	for !p.accept("}") {
		if p.cur().kind == 0 {
			p.fail("a block without an end")
		}
		out = append(out, p.statement()...)
	}
	return out
}

// body is what a condition governs: a block's statements, or the one statement.
func (p *parser) body() []*Stmt {
	if p.accept("{") {
		return p.list()
	}
	s := p.statement()
	if len(s) == 1 && s[0].Kind == Empty {
		return []*Stmt{}
	}
	return s
}

func (p *parser) condition() *Expr {
	p.want("(")
	e := p.expr(1)
	p.want(")")
	return e
}

func (p *parser) statement() []*Stmt {
	one := func(s *Stmt) []*Stmt { return []*Stmt{s} }
	t := p.cur()
	if t.kind == '#' {
		p.fail("a preprocessor line inside the function")
	}
	switch {
	case p.accept(";"):
		return one(&Stmt{Kind: Empty})
	case p.accept("{"):
		return one(&Stmt{Kind: Block, Body: p.list()})
	case t.kind == 'n' && p.peek(1).text == ":" && p.peek(2).text != ":" && t.text != "default":
		p.at += 2
		return one(&Stmt{Kind: Label, Label: t.text})
	}
	// register is a storage class of a local: it stays in front of the type.
	if t.kind == 'n' && t.text == "register" && p.isType(p.peek(1)) {
		p.at++
		out := p.declaration()
		for _, s := range out {
			s.Type = "register " + s.Type
		}
		return out
	}
	if t.kind == 'n' {
		switch t.text {
		case "if":
			p.at++
			s := &Stmt{Kind: If, E: p.condition()}
			s.Body = p.body()
			if p.accept("else") {
				s.Else = p.body()
			}
			return one(s)
		case "while":
			p.at++
			s := &Stmt{Kind: While, E: p.condition()}
			s.Body = p.body()
			return one(s)
		case "do":
			p.at++
			s := &Stmt{Kind: DoWhile, Body: p.body()}
			p.want("while")
			s.E = p.condition()
			p.want(";")
			return one(s)
		case "for":
			return one(p.forLoop())
		case "switch":
			p.at++
			s := &Stmt{Kind: Switch, E: p.condition()}
			p.want("{")
			s.Body = p.list()
			return one(s)
		case "case":
			p.at++
			s := &Stmt{Kind: Case, E: p.expr(precCond)}
			p.want(":")
			return one(s)
		case "default":
			p.at++
			p.want(":")
			return one(&Stmt{Kind: Case})
		case "return":
			p.at++
			s := &Stmt{Kind: Return}
			if !p.is(";") {
				s.E = p.expr(1)
			}
			p.want(";")
			return one(s)
		case "goto":
			p.at++
			s := &Stmt{Kind: Goto, Label: p.name()}
			p.want(";")
			return one(s)
		case "break", "continue":
			p.at++
			p.want(";")
			if t.text == "break" {
				return one(&Stmt{Kind: Break})
			}
			return one(&Stmt{Kind: Continue})
		case "static":
			if p.isType(p.peek(1)) {
				p.at++
				out := p.declaration()
				for _, d := range out {
					d.Type = "static " + d.Type
				}
				return out
			}
			p.fail("%q inside the function", t.text)
		case "extern", "try", "throw", "class", "typedef", "__asm", "_asm", "asm":
			p.fail("%q inside the function", t.text)
		}
		if p.isType(t) && p.peek(1).text != "::" && p.peek(1).text != "(" && !usesAValue(p.peek(1).text) {
			return p.declaration()
		}
	}
	e := p.expr(1)
	p.want(";")
	return one(&Stmt{Kind: Simple, E: e})
}

func (p *parser) forLoop() *Stmt {
	p.at++
	p.want("(")
	s := &Stmt{Kind: For}
	if p.isType(p.cur()) && p.peek(1).text != "(" {
		s.Type = p.typeName(false)
	}
	if !p.is(";") {
		s.Init = p.expr(1)
	}
	p.want(";")
	if !p.is(";") {
		s.E = p.expr(1)
	}
	p.want(";")
	if !p.is(")") {
		s.Step = p.expr(1)
	}
	p.want(")")
	s.Body = p.body()
	return s
}

// declaration reads local variables: one statement each.
func (p *parser) declaration() []*Stmt {
	ty := p.typeName(false)
	base := strings.TrimRight(ty, "* ")
	var out []*Stmt
	for {
		s := &Stmt{Kind: Decl, Type: ty}
		if p.is("(") && p.peek(1).text == "*" {
			// int (*f)(int): a pointer to a function
			p.at += 2
			s.Label = p.name()
			p.want(")")
			from := p.at
			p.want("(")
			for depth := 1; depth > 0; p.at++ {
				switch {
				case p.cur().kind == 0:
					p.fail("a declaration without an end")
				case p.is("("):
					depth++
				case p.is(")"):
					depth--
				}
			}
			s.Type = ty + " (*)" + p.src[p.toks[from].start:p.toks[p.at-1].end]
		} else {
			s.Label = p.name()
		}
		if p.is("[") {
			from := p.at
			for !p.is("=") && !p.is(",") && !p.is(";") {
				if p.cur().kind == 0 {
					p.fail("a declaration without an end")
				}
				p.at++
			}
			s.Suffix = p.src[p.toks[from].start:p.toks[p.at-1].end]
		}
		if p.is("(") { // T x(a, b): the arguments of a constructor, kept as written
			from := p.at
			p.at++
			for depth := 1; depth > 0; p.at++ {
				switch {
				case p.cur().kind == 0:
					p.fail("a declaration without an end")
				case p.is("("):
					depth++
				case p.is(")"):
					depth--
				}
			}
			s.Suffix += p.src[p.toks[from].start:p.toks[p.at-1].end]
		}
		if p.accept("=") {
			if p.is("{") {
				p.fail("an initialiser list")
			}
			s.E = p.expr(precAssign)
		}
		out = append(out, s)
		if p.accept(";") {
			return out
		}
		p.want(",")
		stars := ""
		for p.accept("*") {
			stars += "*"
		}
		if ty = base; stars != "" {
			ty = base + " " + stars
		}
	}
}

// expr reads an expression whose operators bind at least as tightly as least.
func (p *parser) expr(least int) *Expr {
	l := p.unary()
	for {
		t := p.cur()
		if t.kind != 'p' {
			return l
		}
		if t.text == "?" && precCond >= least {
			p.at++
			a := p.expr(1)
			p.want(":")
			l = &Expr{Op: Cond, Kids: []*Expr{l, a, p.expr(precAssign)}}
			continue
		}
		q, ok := precedence[t.text]
		if !ok || q < least {
			return l
		}
		p.at++
		next := q + 1
		if q == precAssign {
			next = q
		}
		l = Bin(t.text, l, p.expr(next))
	}
}

func (p *parser) unary() *Expr {
	t := p.cur()
	if t.kind == 'p' {
		switch t.text {
		case "-", "+", "!", "~", "*", "&", "++", "--":
			p.at++
			return Un(t.text, p.unary())
		case "(":
			if p.isType(p.peek(1)) && !usesAValue(p.peek(2).text) {
				p.at++
				ty := p.typeName(true)
				p.want(")")
				return &Expr{Op: Cast, Text: ty, Kids: []*Expr{p.unary()}}
			}
		}
	}
	if t.kind == 'n' && t.text == "new" && p.peek(2).text == "(" {
		p.at++
		e := &Expr{Op: New, Text: p.cur().text}
		p.at++
		p.want("(")
		for p.cur().text != ")" {
			e.Kids = append(e.Kids, p.expr(precAssign))
			if p.cur().text != "," {
				break
			}
			p.at++
		}
		p.want(")")
		return e
	}
	return p.postfix()
}

func (p *parser) postfix() *Expr {
	var e *Expr
	t := p.cur()
	switch {
	case t.text == "sizeof" && t.kind == 'n' && p.peek(1).text != "(":
		// sizeof of an expression needs no brackets; they are written again.
		p.at++
		from := p.at
		p.unary()
		e = &Expr{Op: Sizeof, Text: p.src[p.toks[from].start:p.toks[p.at-1].end]}
	case t.text == "sizeof" && t.kind == 'n':
		p.at++
		p.want("(")
		from := p.at
		for depth := 1; ; p.at++ {
			if p.cur().kind == 0 {
				p.fail("sizeof without an end")
			}
			if p.is("(") {
				depth++
			} else if p.is(")") {
				if depth--; depth == 0 {
					break
				}
			}
		}
		e = &Expr{Op: Sizeof, Text: p.src[p.toks[from].start:p.toks[p.at-1].end]}
		p.at++
	case t.text == "new":
		// new T, new T(a) and new T[n] are kept as written: no rewrite looks inside one
		p.at++
		if p.isType(p.cur()) {
			p.typeName(false)
		} else {
			p.name() // a class that only a header declares
		}
		for p.is("(") || p.is("[") {
			for depth := 0; ; {
				switch {
				case p.cur().kind == 0:
					p.fail("a new expression without an end")
				case p.is("(") || p.is("["):
					depth++
				case p.is(")") || p.is("]"):
					depth--
				}
				p.at++
				if depth == 0 {
					break
				}
			}
		}
		e = N(p.src[t.start:p.toks[p.at-1].end])
	case t.text == "delete":
		p.at++
		if p.accept("[") {
			p.want("]")
		}
		p.unary()
		e = N(p.src[t.start:p.toks[p.at-1].end])
	case t.text == "operator" || t.text == "throw":
		p.fail("%q in an expression", t.text)
	case t.kind == 'n':
		e = N(p.name())
		for p.is("::") {
			p.at++
			e.Text += "::" + p.name()
		}
	case t.text == "::":
		p.at++
		e = N("::" + p.name())
	case t.kind == '0':
		p.at++
		e = Num(t.text)
	case p.accept("("):
		e = p.expr(1)
		p.want(")")
	default:
		p.fail("%q in an expression", t.text)
	}
	for {
		switch {
		case p.accept("("):
			e = &Expr{Op: Call, Kids: []*Expr{e}}
			for !p.accept(")") {
				if len(e.Kids) > 1 {
					p.want(",")
				}
				e.Kids = append(e.Kids, p.expr(precAssign))
			}
		case p.accept("["):
			i := p.expr(1)
			p.want("]")
			e = &Expr{Op: Index, Kids: []*Expr{e, i}}
		case p.accept("."):
			e = &Expr{Op: Dot, Text: p.member(), Kids: []*Expr{e}}
		case p.accept("->"):
			e = &Expr{Op: Arrow, Text: p.member(), Kids: []*Expr{e}}
		case p.accept("++"):
			e = &Expr{Op: Post, Text: "++", Kids: []*Expr{e}}
		case p.accept("--"):
			e = &Expr{Op: Post, Text: "--", Kids: []*Expr{e}}
		default:
			return e
		}
	}
}

func (p *parser) member() string {
	n := p.name()
	for p.accept("::") {
		n += "::" + p.name()
	}
	return n
}
