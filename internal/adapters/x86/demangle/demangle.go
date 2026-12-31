// Package demangle reads Microsoft Visual C++ decorated names (the 32-bit x86 scheme of Visual C++ 4 to 7.1) into the
// parts the class layout reader needs: the class, the method, its access, whether it is static, virtual or const, its
// calling convention, its return type and its argument types.
//
// The reader is strict. A name it does not read to the end is an error, never a partial result: a caller counts those
// and reports them. Type names are rendered as C++ text for reports; they are not used to compare types.
package demangle

import (
	"errors"
	"fmt"
	"strings"
)

// Kind says what a decorated name names.
type Kind string

// The kinds of name Parse returns.
const (
	// KindFunction is a function: a member, a static member or a free function.
	KindFunction Kind = "function"
	// KindData is a variable or a static data member.
	KindData Kind = "data"
	// KindVFTable is a virtual function table, ??_7Class@@6B@ or with bases ??_7Class@@6BBase@@@.
	KindVFTable Kind = "vftable"
	// KindSpecial is a compiler-made name Parse knows by its code but does not read further: a string literal, the
	// virtual base table, a run-time type information record, a local static guard.
	KindSpecial Kind = "special"
)

// Access is the access level a member function is declared with.
type Access string

// The access levels, and Global for a function that is not a member.
const (
	Private   Access = "private"
	Protected Access = "protected"
	Public    Access = "public"
	Global    Access = "global"
)

// Symbol is one decorated name, read.
type Symbol struct {
	// Raw is the decorated name.
	Raw string
	// Kind says what the name names.
	Kind Kind
	// Scope holds the enclosing names from the outermost in, for example ["ns", "Outer"] for ns::Outer::Name. For a
	// member it ends with the class; for a free function it is the namespace.
	Scope []string
	// Name is the function or variable name; for a constructor or destructor it is the class's own name, and for an
	// operator it is "operator+" and so on. Template arguments are written out.
	Name string
	// IsMember is true for a member function or a static data member: the last of Scope is a class.
	IsMember bool
	// Access is the declared access of a member, Global otherwise.
	Access Access
	// Static, Virtual, Const and Volatile are the member function's own declarations (Const and Volatile qualify this).
	Static, Virtual, Const, Volatile bool
	// Ctor, Dtor and Operator mark the special member names.
	Ctor, Dtor, Operator bool
	// Convention is "cdecl", "pascal", "thiscall", "stdcall" or "fastcall".
	Convention string
	// Return is the return type as text; "" for a constructor or destructor.
	Return string
	// Args are the argument types as text, without this; empty for (void). A final "..." is a variable argument list.
	Args []string
	// Bases are the base classes a vftable name lists after its class, outermost scope first within each.
	Bases []string
	// Type is the type of a variable.
	Type string
	// Uses are the named types of the return and argument types, without template instances.
	Uses []Use
	// UsesTemplate is true when a type of the signature is, or sits in, a template instance: a header cannot declare
	// the function without the template.
	UsesTemplate bool
}

// Class returns the member's class, qualified with "::": the whole Scope joined. It is "" for a free function.
func (s Symbol) Class() string {
	if !s.IsMember {
		return ""
	}
	return strings.Join(s.Scope, "::")
}

// Qualified returns the name with its scope, for example "ns::Outer::Name".
func (s Symbol) Qualified() string {
	return strings.Join(append(append([]string(nil), s.Scope...), s.Name), "::")
}

// ErrUnsupported marks a name of a form the reader does not read; the text says which.
var ErrUnsupported = errors.New("demangle: unsupported name")

// Parse reads one decorated name.
func Parse(raw string) (Symbol, error) {
	p := &parser{s: raw, ctx: &context{}}
	sym, err := p.symbol()
	if err != nil {
		return Symbol{}, fmt.Errorf("%q: %w", raw, err)
	}
	sym.Raw = raw
	sym.Uses, sym.UsesTemplate = p.uses, p.sawTmpl
	return sym, nil
}

// TypeName reads the name of a run-time type information record, ".?AVName@Scope@@" for a class, ".?AU" for a struct
// and ".?AT" for a union, and returns the kind and the qualified name.
func TypeName(raw string) (kind, name string, err error) {
	rest, ok := strings.CutPrefix(raw, ".?A")
	if !ok || rest == "" {
		return "", "", fmt.Errorf("%q: not a run-time type name", raw)
	}
	kinds := map[byte]string{'V': "class", 'U': "struct", 'T': "union"}
	kind, ok = kinds[rest[0]]
	if !ok {
		return "", "", fmt.Errorf("%q: %w: not a class, struct or union", raw, ErrUnsupported)
	}
	p := &parser{s: rest[1:], ctx: &context{}}
	scope, err := p.scopeList()
	if err != nil {
		return "", "", fmt.Errorf("%q: %w", raw, err)
	}
	if p.pos != len(p.s) {
		return "", "", fmt.Errorf("%q: %d characters follow the name", raw, len(p.s)-p.pos)
	}
	return kind, scopeText(scope), nil
}

// Use is a named type a decorated name mentions: its kind ("class", "struct", "union" or "enum") and qualified name.
type Use struct{ Kind, Name string }

// context is the table of names and the table of argument types a name can refer back to, ten of each at most.
type context struct {
	names  []string
	params []string
}

type parser struct {
	s       string
	pos     int
	ctx     *context
	uses    []Use
	sawTmpl bool
}

// use records a named type the name mentions. A type that is, or sits in, a template instance cannot be declared
// without the template, so it only marks the symbol.
func (p *parser) use(kind string, scope []string) {
	for _, part := range scope {
		if strings.Contains(part, "<") {
			p.sawTmpl = true
			return
		}
	}
	u := Use{Kind: kind, Name: scopeText(scope)}
	for _, have := range p.uses {
		if have == u {
			return
		}
	}
	p.uses = append(p.uses, u)
}

func (p *parser) fail(format string, args ...any) error {
	return fmt.Errorf("at %d: %s", p.pos, fmt.Sprintf(format, args...))
}

func (p *parser) unsupported(what string) error {
	return fmt.Errorf("%w: %s at %d", ErrUnsupported, what, p.pos)
}

func (p *parser) peek() byte {
	if p.pos >= len(p.s) {
		return 0
	}
	return p.s[p.pos]
}

func (p *parser) next() (byte, error) {
	if p.pos >= len(p.s) {
		return 0, p.fail("the name ends early")
	}
	c := p.s[p.pos]
	p.pos++
	return c, nil
}

func (p *parser) eat(prefix string) bool {
	if strings.HasPrefix(p.s[p.pos:], prefix) {
		p.pos += len(prefix)
		return true
	}
	return false
}

// operators are the codes after ?? that name an operator, by their code.
var operators = map[string]string{
	"2": "operator new", "3": "operator delete", "4": "operator=", "5": "operator>>", "6": "operator<<",
	"7": "operator!", "8": "operator==", "9": "operator!=", "A": "operator[]", "B": "operator cast", "C": "operator->",
	"D": "operator*", "E": "operator++", "F": "operator--", "G": "operator-", "H": "operator+", "I": "operator&",
	"J": "operator->*", "K": "operator/", "L": "operator%", "M": "operator<", "N": "operator<=", "O": "operator>",
	"P": "operator>=", "Q": "operator,", "R": "operator()", "S": "operator~", "T": "operator^", "U": "operator|",
	"V": "operator&&", "W": "operator||", "X": "operator*=", "Y": "operator+=", "Z": "operator-=",
	"_0": "operator/=", "_1": "operator%=", "_2": "operator>>=", "_3": "operator<<=", "_4": "operator&=",
	"_5": "operator|=", "_6": "operator^=", "_U": "operator new[]", "_V": "operator delete[]",
}

func (p *parser) symbol() (Symbol, error) {
	if !p.eat("?") {
		return Symbol{}, p.fail("not a decorated name: it does not start with ?")
	}
	var sym Symbol
	if p.peek() == '?' && !strings.HasPrefix(p.s[p.pos:], "?$") {
		p.pos++
		return p.special(sym)
	}
	name, err := p.fragment()
	if err != nil {
		return sym, err
	}
	sym.Name = name
	return p.rest(sym)
}

// special reads a name that starts with ??.
func (p *parser) special(sym Symbol) (Symbol, error) {
	switch {
	case p.eat("_7"):
		scope, err := p.scopeList()
		if err != nil {
			return sym, err
		}
		if !p.eat("6B") {
			return sym, p.unsupported("a vftable name without 6B")
		}
		sym.Kind, sym.Scope, sym.IsMember = KindVFTable, reverse(scope), true
		sym.Name = scope[0]
		for p.peek() != '@' {
			if p.pos >= len(p.s) {
				return sym, p.fail("the vftable's base list is cut off")
			}
			base, err := p.scopeList()
			if err != nil {
				return sym, err
			}
			sym.Bases = append(sym.Bases, strings.Join(reverse(base), "::"))
		}
		p.pos++
		return p.end(sym)
	case p.eat("_C"), p.eat("_B"), p.eat("_R"), p.eat("_8"), p.eat("_G"), p.eat("_E"), p.eat("_F"), p.eat("_D"),
		p.eat("_H"), p.eat("_I"), p.eat("_J"), p.eat("_K"), p.eat("_L"), p.eat("_M"), p.eat("_A"), p.eat("_9"):
		sym.Kind = KindSpecial
		sym.Name = p.s[:p.pos]
		p.pos = len(p.s)
		return sym, nil
	}
	code := p.s[p.pos:]
	var opName string
	switch {
	case strings.HasPrefix(code, "0"):
		sym.Ctor, opName = true, ""
		p.pos++
	case strings.HasPrefix(code, "1"):
		sym.Dtor, opName = true, ""
		p.pos++
	default:
		for _, n := range []int{2, 1} {
			if len(code) >= n {
				if name, ok := operators[code[:n]]; ok {
					opName = name
					p.pos += n
					sym.Operator = true
					break
				}
			}
		}
		if opName == "" {
			return sym, p.unsupported("a special name code")
		}
	}
	sym.Name = opName
	if sym.Ctor || sym.Dtor {
		// The constructor's name is read from the scope: the class itself.
		scope, err := p.scopeListPeek()
		if err != nil {
			return sym, err
		}
		sym.Name = scope[0]
		if sym.Dtor {
			sym.Name = "~" + scope[0]
		}
	}
	return p.rest(sym)
}

// scopeListPeek reads a scope list and rewinds it, to learn the class a constructor belongs to.
func (p *parser) scopeListPeek() ([]string, error) {
	saved, names, params := p.pos, append([]string(nil), p.ctx.names...), append([]string(nil), p.ctx.params...)
	scope, err := p.scopeList()
	p.pos, p.ctx.names, p.ctx.params = saved, names, params
	return scope, err
}

func reverse(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	out := make([]string, len(s))
	for i, v := range s {
		out[len(s)-1-i] = v
	}
	return out
}

// rest reads the scope list and the encoding that follow the first name.
func (p *parser) rest(sym Symbol) (Symbol, error) {
	var scope []string
	if p.eat("@") {
		// No scope: a free function or variable of the global namespace.
		scope = nil
	} else {
		var err error
		if scope, err = p.scopeList(); err != nil {
			return sym, err
		}
	}
	sym.Scope = reverse(scope)
	c, err := p.next()
	if err != nil {
		return sym, err
	}
	if c >= '0' && c <= '5' {
		return p.data(sym, c)
	}
	if c < 'A' || c > 'Z' {
		return sym, p.fail("%q does not start a function encoding", c)
	}
	sym.Kind = KindFunction
	sym.Access = Global
	if c >= 'A' && c <= 'X' {
		sym.IsMember = true
		sym.Access = [...]Access{Private, Protected, Public}[(c-'A')/8]
		switch (c - 'A') % 8 / 2 {
		case 1:
			sym.Static = true
		case 2:
			sym.Virtual = true
		case 3:
			return sym, p.unsupported("a thunk")
		}
		if (c-'A')%8/2 == 0 || (c-'A')%8/2 == 2 {
			cv, err := p.next()
			if err != nil {
				return sym, err
			}
			if cv < 'A' || cv > 'D' {
				return sym, p.fail("%q is not a this qualifier", cv)
			}
			sym.Const, sym.Volatile = cv == 'B' || cv == 'D', cv == 'C' || cv == 'D'
		}
	}
	conv, err := p.convention()
	if err != nil {
		return sym, err
	}
	sym.Convention = conv
	if sym.Ctor || sym.Dtor {
		if !p.eat("@") {
			return sym, p.fail("a constructor or destructor with a return type")
		}
	} else {
		if sym.Return, err = p.returnType(); err != nil {
			return sym, err
		}
	}
	if sym.Args, err = p.arguments(); err != nil {
		return sym, err
	}
	return p.end(sym)
}

// end checks that the throw specification Z is the last character.
func (p *parser) end(sym Symbol) (Symbol, error) {
	if sym.Kind == KindVFTable && p.pos == len(p.s) {
		return sym, nil
	}
	if !p.eat("Z") {
		return sym, p.fail("the name does not end in Z")
	}
	if p.pos != len(p.s) {
		return sym, p.fail("%d characters follow the end of the name", len(p.s)-p.pos)
	}
	return sym, nil
}

// data reads a variable: its storage code is c.
func (p *parser) data(sym Symbol, c byte) (Symbol, error) {
	sym.Kind = KindData
	sym.Access = Global
	if c <= '2' {
		sym.IsMember, sym.Static = true, true
		sym.Access = [...]Access{Private, Protected, Public}[c-'0']
	}
	typ, err := p.typ()
	if err != nil {
		return sym, err
	}
	sym.Type = typ
	if cv, err := p.next(); err != nil || cv < 'A' || cv > 'D' {
		return sym, p.fail("a variable's qualifier is missing")
	}
	if p.pos != len(p.s) {
		return sym, p.fail("%d characters follow the end of the variable", len(p.s)-p.pos)
	}
	return sym, nil
}

func (p *parser) convention() (string, error) {
	c, err := p.next()
	if err != nil {
		return "", err
	}
	switch c {
	case 'A', 'B':
		return "cdecl", nil
	case 'C', 'D':
		return "pascal", nil
	case 'E', 'F':
		return "thiscall", nil
	case 'G', 'H':
		return "stdcall", nil
	case 'I', 'J':
		return "fastcall", nil
	}
	return "", p.fail("%q is not a calling convention", c)
}

// returnType reads a return type: a type, or ?A followed by a type for a class returned by value.
func (p *parser) returnType() (string, error) {
	if p.eat("?") {
		cv, err := p.next()
		if err != nil || cv < 'A' || cv > 'D' {
			return "", p.fail("a return qualifier is missing")
		}
		t, err := p.typ()
		if err != nil {
			return "", err
		}
		if cv == 'B' || cv == 'D' {
			t = "const " + t
		}
		return t, nil
	}
	return p.typ()
}

// arguments reads the argument list: XZ for none, or types ended by @ (and then Z), or ended by an ellipsis Z.
func (p *parser) arguments() ([]string, error) {
	if p.peek() == 'X' {
		p.pos++
		return nil, nil
	}
	var args []string
	for {
		switch p.peek() {
		case 0:
			return nil, p.fail("the argument list is cut off")
		case '@':
			p.pos++
			return args, nil
		case 'Z':
			p.pos++
			return append(args, "..."), nil
		}
		start := p.pos
		if c := p.peek(); c >= '0' && c <= '9' {
			p.pos++
			if int(c-'0') >= len(p.ctx.params) {
				return nil, p.fail("argument back reference %c has no target", c)
			}
			args = append(args, p.ctx.params[c-'0'])
			continue
		}
		t, err := p.typ()
		if err != nil {
			return nil, err
		}
		if p.pos-start > 1 && len(p.ctx.params) < 10 {
			p.ctx.params = append(p.ctx.params, t)
		}
		args = append(args, t)
	}
}

// scopeList reads name fragments up to and including the @ that ends the list, innermost first.
func (p *parser) scopeList() ([]string, error) {
	var out []string
	for {
		if p.pos >= len(p.s) {
			return nil, p.fail("the scope list is cut off")
		}
		if p.peek() == '@' {
			p.pos++
			if len(out) == 0 {
				return nil, p.fail("an empty scope list")
			}
			return out, nil
		}
		f, err := p.fragment()
		if err != nil {
			return nil, err
		}
		out = append(out, f)
	}
}

// fragment reads one name: a back reference, a template instance or a plain name ended by @.
func (p *parser) fragment() (string, error) {
	c := p.peek()
	switch {
	case c >= '0' && c <= '9':
		p.pos++
		if int(c-'0') >= len(p.ctx.names) {
			return "", p.fail("name back reference %c has no target", c)
		}
		return p.ctx.names[c-'0'], nil
	case strings.HasPrefix(p.s[p.pos:], "?$"):
		return p.template()
	case c == '?':
		return "", p.unsupported("a local scope name")
	}
	end := strings.IndexByte(p.s[p.pos:], '@')
	if end <= 0 {
		return "", p.fail("a name without its @")
	}
	name := p.s[p.pos : p.pos+end]
	p.pos += end + 1
	p.remember(name)
	return name, nil
}

func (p *parser) remember(name string) {
	if len(p.ctx.names) < 10 {
		p.ctx.names = append(p.ctx.names, name)
	}
}

// template reads ?$Name@arguments@ with its own tables, then remembers the whole instance in the outer one.
func (p *parser) template() (string, error) {
	p.pos += 2
	outer := p.ctx
	p.ctx = &context{}
	defer func() { p.ctx = outer }()
	end := strings.IndexByte(p.s[p.pos:], '@')
	if end <= 0 {
		return "", p.fail("a template name without its @")
	}
	name := p.s[p.pos : p.pos+end]
	p.pos += end + 1
	p.remember(name)
	var args []string
	for {
		if p.pos >= len(p.s) {
			return "", p.fail("the template arguments are cut off")
		}
		if p.peek() == '@' {
			p.pos++
			break
		}
		a, err := p.templateArgument()
		if err != nil {
			return "", err
		}
		args = append(args, a)
	}
	text := name + "<" + strings.Join(args, ", ")
	if strings.HasSuffix(text, ">") {
		text += " "
	}
	text += ">"
	if len(outer.names) < 10 {
		outer.names = append(outer.names, text)
	}
	return text, nil
}

func (p *parser) templateArgument() (string, error) {
	if p.eat("$0") {
		n, err := p.number()
		return fmt.Sprint(n), err
	}
	if strings.HasPrefix(p.s[p.pos:], "$") {
		return "", p.unsupported("a template argument that is not a type or an integer")
	}
	if c := p.peek(); c >= '0' && c <= '9' {
		p.pos++
		if int(c-'0') >= len(p.ctx.params) {
			return "", p.fail("argument back reference %c has no target", c)
		}
		return p.ctx.params[c-'0'], nil
	}
	start := p.pos
	t, err := p.typ()
	if err != nil {
		return "", err
	}
	if p.pos-start > 1 && len(p.ctx.params) < 10 {
		p.ctx.params = append(p.ctx.params, t)
	}
	return t, nil
}

// number reads an encoded number: one digit for 1 to 10, or hex letters A to P ended by @, with a leading ? for a
// negative one.
func (p *parser) number() (int, error) {
	neg := p.eat("?")
	c, err := p.next()
	if err != nil {
		return 0, err
	}
	var n int
	if c >= '0' && c <= '9' {
		n = int(c-'0') + 1
	} else {
		p.pos--
		for {
			d, err := p.next()
			if err != nil {
				return 0, err
			}
			if d == '@' {
				break
			}
			if d < 'A' || d > 'P' || n > 1<<24 {
				return 0, p.fail("%q is not a number digit", d)
			}
			n = n<<4 | int(d-'A')
		}
	}
	if neg {
		n = -n
	}
	return n, nil
}

// scopeText renders a name list read by scopeList (innermost first) as Outer::Inner.
func scopeText(scope []string) string { return strings.Join(reverse(scope), "::") }

var primitives = map[byte]string{
	'C': "signed char", 'D': "char", 'E': "unsigned char", 'F': "short", 'G': "unsigned short", 'H': "int",
	'I': "unsigned int", 'J': "long", 'K': "unsigned long", 'M': "float", 'N': "double", 'O': "long double",
	'X': "void",
}

var extended = map[byte]string{
	'N': "bool", 'J': "__int64", 'K': "unsigned __int64", 'W': "wchar_t", 'D': "__int8", 'E': "unsigned __int8",
	'F': "__int16", 'G': "unsigned __int16", 'H': "__int32", 'I': "unsigned __int32",
}

// typ reads one type.
func (p *parser) typ() (string, error) {
	c, err := p.next()
	if err != nil {
		return "", err
	}
	if t, ok := primitives[c]; ok {
		return t, nil
	}
	switch c {
	case '_':
		d, err := p.next()
		if err != nil {
			return "", err
		}
		if t, ok := extended[d]; ok {
			return t, nil
		}
		return "", p.fail("_%c is not a type", d)
	case 'T', 'U', 'V':
		scope, err := p.scopeList()
		if err != nil {
			return "", err
		}
		prefix := map[byte]string{'T': "union ", 'U': "", 'V': ""}[c]
		p.use(map[byte]string{'T': "union", 'U': "struct", 'V': "class"}[c], scope)
		return prefix + scopeText(scope), nil
	case 'W':
		d, err := p.next()
		if err != nil {
			return "", err
		}
		if d < '0' || d > '8' {
			return "", p.fail("W%c is not an enum", d)
		}
		scope, err := p.scopeList()
		if err != nil {
			return "", err
		}
		p.use("enum", scope)
		return "enum " + scopeText(scope), nil
	case 'P', 'Q', 'R', 'S', 'A', 'B':
		return p.pointer(c)
	case 'Y':
		n, err := p.number()
		if err != nil || n < 1 || n > 8 {
			return "", p.fail("an array with %d dimensions", n)
		}
		dims := ""
		for i := 0; i < n; i++ {
			d, err := p.number()
			if err != nil {
				return "", err
			}
			dims += fmt.Sprintf("[%d]", d)
		}
		elem, err := p.typ()
		return elem + dims, err
	}
	return "", p.fail("%q does not start a type", c)
}

// pointer reads what follows P, Q, R, S, A or B.
func (p *parser) pointer(c byte) (string, error) {
	if c == 'P' && p.eat("6") {
		conv, err := p.convention()
		if err != nil {
			return "", err
		}
		ret, err := p.typ()
		if err != nil {
			return "", err
		}
		args, err := p.arguments()
		if err != nil {
			return "", err
		}
		if !p.eat("Z") {
			return "", p.fail("a function pointer type does not end in Z")
		}
		return fmt.Sprintf("%s (__%s *)(%s)", ret, conv, strings.Join(args, ", ")), nil
	}
	cv, err := p.next()
	if err != nil {
		return "", err
	}
	if cv < 'A' || cv > 'D' {
		return "", p.fail("%q is not a pointee qualifier", cv)
	}
	target, err := p.typ()
	if err != nil {
		return "", err
	}
	if cv == 'B' || cv == 'D' {
		target = "const " + target
	}
	if cv == 'C' || cv == 'D' {
		target = "volatile " + target
	}
	switch c {
	case 'P':
		return target + "*", nil
	case 'Q':
		return target + "* const", nil
	case 'R':
		return target + "* volatile", nil
	case 'S':
		return target + "* const volatile", nil
	case 'A':
		return target + "&", nil
	}
	return target + "& volatile", nil
}
