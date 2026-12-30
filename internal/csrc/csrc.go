// Package csrc reads and writes the plain C and C++ of a one-function source file as a syntax tree.
//
// It covers what a matched function of the nineties needs: structures, externs and prototypes, then one function made of
// ordinary statements. It is not a C++ front end. A source that uses anything else (a template, a class definition inside
// the function, an initialiser list, a preprocessor line after the first declaration) is refused with the line, never
// guessed at.
package csrc

import "strings"

// Op is the kind of an expression.
type Op int

// The kinds of expression. The comment says what Text and Kids hold.
const (
	Name   Op = iota // Text is the identifier, qualified names included
	Number           // Text is the literal, as written: a number, a character or a string
	Call             // Kids are the callee and the arguments
	Index            // Kids are the array and the subscript
	Dot              // Text is the member, Kids the object
	Arrow            // Text is the member, Kids the pointer
	Cast             // Text is the type, Kids the operand
	Unary            // Text is the operator in front, Kids the operand
	Post             // Text is ++ or --, Kids the operand
	Binary           // Text is the operator, assignments and the comma included; Kids are both operands
	Cond             // Kids are the condition and both values
	Sizeof           // Text is what stands between the parentheses
	New              // Text is the class, Kids the constructor's arguments
)

// Expr is one expression.
type Expr struct {
	Op   Op
	Text string
	Kids []*Expr
}

// StmtKind is the kind of a statement.
type StmtKind int

// The kinds of statement. The comment says which fields are used.
const (
	Simple   StmtKind = iota // E
	If                       // E, Body, Else
	While                    // E, Body
	DoWhile                  // E, Body
	For                      // Init, E, Step, Body; Type when Init declares its variable. Each part may be nil
	Switch                   // E, Body
	Case                     // E; nil for default
	Return                   // E; nil for none
	Goto                     // Label
	Label                    // Label
	Break                    // nothing
	Continue                 // nothing
	Decl                     // Type, Label (the name), Suffix (an array's bounds), E (the first value or nil)
	Block                    // Body
	Empty                    // nothing
)

// Stmt is one statement.
type Stmt struct {
	Kind       StmtKind
	E          *Expr
	Init, Step *Expr
	Body, Else []*Stmt
	Label      string
	Type       string
	Suffix     string
}

// Var is a parameter, a member of a structure or a global.
type Var struct {
	Type   string // with its stars: "unsigned char", "S2 *"
	Name   string
	Suffix string // an array's bounds or a bit-field's width
	Raw    string // a member that is not a plain variable, as written; the other fields are then empty
}

// ItemKind is the kind of a declaration in front of the function.
type ItemKind int

// The kinds of declaration.
const (
	Raw    ItemKind = iota // Text, as written
	Struct                 // Head ("struct S1"), Members
	Global                 // Head ("extern "), V
	Proto                  // Head (what stands before the return type), Ret, V.Name, Text (from the parameters on)
)

// Item is one declaration in front of the function.
type Item struct {
	Kind    ItemKind
	Head    string
	Text    string
	Ret     string
	Conv    string // a prototype's calling convention, between its return type and its name
	V       Var
	Members []Var
}

// Func is the file's function.
type Func struct {
	Head   string // storage and calling convention before the return type
	Ret    string // empty for a constructor or a destructor
	Conv   string // the calling convention between the return type and the name
	Name   string // qualified by its class when it is a member
	Params []Var
	Body   []*Stmt
}

// File is one source file.
type File struct {
	Lead  []string // comment lines in front of everything, such as the function's header line
	Items []*Item
	Func  *Func
	// Words is set by a reader of machine code that saw a register's low half stepped with "inc cx". Visual C++ does that to a
	// field of a local structure, never to a plain short.
	Words bool
	// Known are the type names of the headers that the source includes, as ParseWith was given them.
	Known []string
}

// N, Num, Bin and Un make the common expressions.
func N(name string) *Expr { return &Expr{Op: Name, Text: name} }

// Num is a literal.
func Num(text string) *Expr { return &Expr{Op: Number, Text: text} }

// Bin is a binary expression.
func Bin(op string, a, b *Expr) *Expr { return &Expr{Op: Binary, Text: op, Kids: []*Expr{a, b}} }

// Un is a unary expression.
func Un(op string, a *Expr) *Expr { return &Expr{Op: Unary, Text: op, Kids: []*Expr{a}} }

// Assigns reports whether the expression is an assignment, compound ones included.
func (e *Expr) Assigns() bool {
	if e.Op != Binary {
		return false
	}
	switch e.Text {
	case "==", "!=", "<=", ">=":
		return false
	}
	return strings.HasSuffix(e.Text, "=")
}

// Clone copies an expression.
func (e *Expr) Clone() *Expr {
	if e == nil {
		return nil
	}
	c := &Expr{Op: e.Op, Text: e.Text}
	for _, k := range e.Kids {
		c.Kids = append(c.Kids, k.Clone())
	}
	return c
}

// Equal reports whether two expressions are spelled the same.
func (e *Expr) Equal(o *Expr) bool {
	if e == nil || o == nil {
		return e == o
	}
	if e.Op != o.Op || e.Text != o.Text || len(e.Kids) != len(o.Kids) {
		return false
	}
	for i := range e.Kids {
		if !e.Kids[i].Equal(o.Kids[i]) {
			return false
		}
	}
	return true
}

// Clone copies a statement.
func (s *Stmt) Clone() *Stmt {
	c := *s
	c.E, c.Init, c.Step = s.E.Clone(), s.Init.Clone(), s.Step.Clone()
	c.Body, c.Else = CloneList(s.Body), CloneList(s.Else)
	return &c
}

// CloneList copies statements.
func CloneList(l []*Stmt) []*Stmt {
	if l == nil {
		return nil
	}
	out := make([]*Stmt, len(l))
	for i, s := range l {
		out[i] = s.Clone()
	}
	return out
}

// Clone copies a file.
func (f *File) Clone() *File {
	c := &File{Lead: append([]string(nil), f.Lead...), Words: f.Words, Known: f.Known}
	for _, it := range f.Items {
		n := *it
		n.Members = append([]Var(nil), it.Members...)
		c.Items = append(c.Items, &n)
	}
	fn := *f.Func
	fn.Params = append([]Var(nil), f.Func.Params...)
	fn.Body = CloneList(f.Func.Body)
	c.Func = &fn
	return c
}

// precedence of the binary operators, higher binds tighter.
var precedence = map[string]int{
	",": 1, "=": 2, "+=": 2, "-=": 2, "*=": 2, "/=": 2, "%=": 2, "&=": 2, "|=": 2, "^=": 2, "<<=": 2, ">>=": 2,
	"||": 4, "&&": 5, "|": 6, "^": 7, "&": 8, "==": 9, "!=": 9, "<": 10, ">": 10, "<=": 10, ">=": 10,
	"<<": 11, ">>": 11, "+": 12, "-": 12, "*": 13, "/": 13, "%": 13,
	"->*": precMember, ".*": precMember,
}

const (
	precCond    = 3
	precAssign  = 2
	precMember  = 14 // the pointer-to-member operators, tighter than any arithmetic
	precUnary   = 14
	precPostfix = 15
	precPrimary = 16
)

func (e *Expr) prec() int {
	switch e.Op {
	case Binary:
		return precedence[e.Text]
	case Cond:
		return precCond
	case Unary, Cast, New:
		return precUnary
	case Call, Index, Dot, Arrow, Post:
		return precPostfix
	}
	return precPrimary
}

// String writes the expression with the parentheses it needs. A shift, a comparison or a bit operation inside another
// binary operator is put in parentheses too, so that nobody has to know the table by heart.
func (e *Expr) String() string {
	var b strings.Builder
	e.write(&b)
	return b.String()
}

func (e *Expr) sub(b *strings.Builder, k *Expr, least int) {
	if k.prec() < least {
		b.WriteByte('(')
		k.write(b)
		b.WriteByte(')')
		return
	}
	k.write(b)
}

func (e *Expr) write(b *strings.Builder) {
	switch e.Op {
	case Name, Number:
		b.WriteString(e.Text)
	case Sizeof:
		b.WriteString("sizeof(" + e.Text + ")")
	case Call:
		e.sub(b, e.Kids[0], precPostfix)
		b.WriteByte('(')
		for i, a := range e.Kids[1:] {
			if i > 0 {
				b.WriteString(", ")
			}
			e.sub(b, a, precAssign)
		}
		b.WriteByte(')')
	case Index:
		e.sub(b, e.Kids[0], precPostfix)
		b.WriteByte('[')
		e.Kids[1].write(b)
		b.WriteByte(']')
	case Dot, Arrow:
		e.sub(b, e.Kids[0], precPostfix)
		if e.Op == Dot {
			b.WriteByte('.')
		} else {
			b.WriteString("->")
		}
		b.WriteString(e.Text)
	case Cast:
		b.WriteString("(" + e.Text + ")")
		e.sub(b, e.Kids[0], precUnary)
	case Unary:
		b.WriteString(e.Text)
		k := e.Kids[0].String()
		if e.Kids[0].prec() < precUnary || (k != "" && k[0] == e.Text[0] && strings.IndexByte("+-&", e.Text[0]) >= 0) {
			k = "(" + k + ")"
		}
		b.WriteString(k)
	case New:
		b.WriteString("new " + e.Text + "(")
		for i, k := range e.Kids {
			if i > 0 {
				b.WriteString(", ")
			}
			e.sub(b, k, precAssign)
		}
		b.WriteString(")")
	case Post:
		e.sub(b, e.Kids[0], precPostfix)
		b.WriteString(e.Text)
	case Binary:
		if e.Text == "->*" || e.Text == ".*" {
			e.sub(b, e.Kids[0], precMember)
			b.WriteString(e.Text)
			e.sub(b, e.Kids[1], precPostfix)
			return
		}
		p := e.prec()
		l, r := p, p+1
		if p == precAssign {
			l, r = p+1, p
		}
		for i, k := range e.Kids {
			least := l
			if i == 1 {
				if e.Text == "," {
					b.WriteString(", ")
				} else {
					b.WriteString(" " + e.Text + " ")
				}
				least = r
			}
			if k.Op == Binary && p > precAssign && p < 12 && k.Text != e.Text && k.prec() > precAssign {
				least = precUnary
			}
			e.sub(b, k, least)
		}
	case Cond:
		e.sub(b, e.Kids[0], precCond+1)
		b.WriteString(" ? ")
		e.sub(b, e.Kids[1], precAssign)
		b.WriteString(" : ")
		e.sub(b, e.Kids[2], precCond)
	}
}

// String writes a declaration: the type, the name and what follows it.
func (v Var) String() string {
	if v.Raw != "" {
		return v.Raw
	}
	if i := strings.Index(v.Type, "(*)"); i >= 0 {
		return v.Type[:i+2] + v.Name + v.Suffix + v.Type[i+2:]
	}
	if strings.HasSuffix(v.Type, "*") || v.Name == "" {
		return v.Type + v.Name + v.Suffix
	}
	return v.Type + " " + v.Name + v.Suffix
}

// page is the text of a file as it is written, and the line each statement begins on.
type page struct {
	strings.Builder
	lines map[*Stmt]int // nil when nobody asks
	line  int
}

func (b *page) WriteString(s string) { // the builder never fails
	if b.lines != nil {
		b.line += strings.Count(s, "\n")
	}
	_, _ = b.Builder.WriteString(s)
}

func (b *page) mark(s *Stmt) {
	if b.lines != nil {
		b.lines[s] = b.line
	}
}

// String writes the whole file.
func (f *File) String() string {
	var b page
	f.write(&b)
	return b.String()
}

// Lines says on which line of String each statement of the function begins, from 1.
func (f *File) Lines() map[*Stmt]int {
	b := page{lines: map[*Stmt]int{}, line: 1}
	f.write(&b)
	return b.lines
}

func (f *File) write(b *page) {
	for _, l := range f.Lead {
		b.WriteString(l + "\n")
	}
	for _, it := range f.Items {
		b.WriteString(it.String() + "\n")
	}
	if len(f.Items) > 0 {
		b.WriteString("\n")
	}
	b.WriteString(f.Func.Signature() + "\n{\n")
	statements(b, f.Func.Body)
	b.WriteString("}\n")
}

// String writes one declaration.
func (it *Item) String() string {
	switch it.Kind {
	case Struct:
		var b strings.Builder
		b.WriteString(it.Head + " {")
		for _, m := range it.Members {
			b.WriteString(" " + m.String() + ";")
		}
		b.WriteString(" };")
		return b.String()
	case Global:
		return it.Head + it.V.String() + ";"
	case Proto:
		name := it.V.Name
		if it.Conv != "" {
			name = it.Conv + " " + name
		}
		return it.Head + Var{Type: it.Ret, Name: name}.String() + it.Text
	}
	return it.Text
}

// Signature is the function's first line.
func (fn *Func) Signature() string {
	parts := make([]string, len(fn.Params))
	for i, p := range fn.Params {
		parts[i] = p.String()
	}
	params := strings.Join(parts, ", ")
	if params == "" {
		params = "void"
	}
	name := fn.Name
	if fn.Conv != "" {
		name = fn.Conv + " " + name
	}
	if fn.Ret == "" {
		if len(fn.Params) == 0 {
			params = ""
		}
		return fn.Head + name + "(" + params + ")"
	}
	return fn.Head + Var{Type: fn.Ret, Name: name}.String() + "(" + params + ")"
}

// StmtText writes the statements of a function's body.
func StmtText(l []*Stmt) string {
	var b page
	statements(&b, l)
	return b.String()
}

func statements(b *page, l []*Stmt) {
	decls := false
	for _, s := range l {
		if s.Kind == Decl {
			decls = true
		} else if decls {
			decls = false
			b.WriteString("\n")
		}
		s.write(b, 1)
	}
}

func writeBody(b *page, l []*Stmt, depth int) {
	for _, s := range l {
		s.write(b, depth)
	}
}

func (s *Stmt) write(b *page, depth int) {
	b.mark(s)
	in := strings.Repeat("    ", depth)
	part := func(e *Expr) string {
		if e == nil {
			return ""
		}
		return e.String()
	}
	switch s.Kind {
	case Simple:
		b.WriteString(in + s.E.String() + ";\n")
	case Decl:
		b.WriteString(in + Var{Type: s.Type, Name: s.Label, Suffix: s.Suffix}.String())
		if s.E != nil {
			b.WriteString(" = " + s.E.String())
		}
		b.WriteString(";\n")
	case If:
		b.WriteString(in + "if (" + s.E.String() + ") {\n")
		writeBody(b, s.Body, depth+1)
		if len(s.Else) > 0 {
			if len(s.Else) == 1 && s.Else[0].Kind == If {
				e := page{lines: b.lines, line: b.line}
				s.Else[0].write(&e, depth)
				b.WriteString(in + "} else " + strings.TrimPrefix(e.String(), in))
				return
			}
			b.WriteString(in + "} else {\n")
			writeBody(b, s.Else, depth+1)
		}
		b.WriteString(in + "}\n")
	case While:
		b.WriteString(in + "while (" + s.E.String() + ") {\n")
		writeBody(b, s.Body, depth+1)
		b.WriteString(in + "}\n")
	case DoWhile:
		b.WriteString(in + "do {\n")
		writeBody(b, s.Body, depth+1)
		b.WriteString(in + "} while (" + s.E.String() + ");\n")
	case For:
		init := part(s.Init)
		if s.Type != "" {
			init = Var{Type: s.Type, Name: init}.String()
		}
		head := init + "; " + part(s.E) + "; " + part(s.Step)
		if s.E == nil && s.Step == nil {
			head = init + ";;"
		}
		b.WriteString(in + "for (" + head + ") {\n")
		writeBody(b, s.Body, depth+1)
		b.WriteString(in + "}\n")
	case Switch:
		b.WriteString(in + "switch (" + s.E.String() + ") {\n")
		for _, c := range s.Body {
			if c.Kind == Case {
				c.write(b, depth)
			} else {
				c.write(b, depth+1)
			}
		}
		b.WriteString(in + "}\n")
	case Case:
		if s.E == nil {
			b.WriteString(in + "default:\n")
		} else {
			b.WriteString(in + "case " + s.E.String() + ":\n")
		}
	case Return:
		if s.E == nil {
			b.WriteString(in + "return;\n")
		} else {
			b.WriteString(in + "return " + s.E.String() + ";\n")
		}
	case Goto:
		b.WriteString(in + "goto " + s.Label + ";\n")
	case Label:
		b.WriteString(s.Label + ":\n")
	case Break:
		b.WriteString(in + "break;\n")
	case Continue:
		b.WriteString(in + "continue;\n")
	case Block:
		b.WriteString(in + "{\n")
		writeBody(b, s.Body, depth+1)
		b.WriteString(in + "}\n")
	case Empty:
		b.WriteString(in + ";\n")
	}
}
