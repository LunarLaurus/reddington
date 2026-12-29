package csrc

import (
	"strconv"
	"strings"
)

// TypeOf is the type an expression has, as far as the file says; int when it does not.
func (f *File) TypeOf(e *Expr) string {
	switch e.Op {
	case Name:
		if e.Text == "this" {
			if i := strings.Index(f.Func.Name, "::"); i > 0 {
				return f.Func.Name[:i] + " *"
			}
		}
		if d := f.local(f.Func.Body, e.Text); d != nil {
			return d.Type
		}
		for _, p := range f.Func.Params {
			if p.Name == e.Text {
				return p.Type
			}
		}
		for _, it := range f.Items {
			if it.Kind == Global && it.V.Name == e.Text {
				return it.V.Type
			}
		}
	case Cast:
		return e.Text
	case Arrow, Dot:
		if m := f.Member(f.TypeOf(e.Kids[0]), e.Text); m != nil {
			return m.Type
		}
	case Call:
		callee := e.Kids[0]
		if callee.Op == Name {
			if callee.Text == f.Func.Name && f.Func.Ret != "void" {
				return f.Func.Ret
			}
			for _, it := range f.Items {
				if it.Kind == Proto && it.V.Name == callee.Text {
					// the calling convention is written with the type, and is no part of it
					ret := it.Ret
					for _, convention := range []string{" __stdcall", " __cdecl", " __fastcall"} {
						ret = strings.TrimSuffix(ret, convention)
					}
					if ret != "void" {
						return ret
					}
				}
			}
		}
		if callee.Op == Arrow || callee.Op == Dot {
			if m := f.method(f.TypeOf(callee.Kids[0]), callee.Text); m != nil && m.Ret != "void" {
				return m.Ret
			}
		}
		if callee.Op == Cast {
			if i := strings.Index(callee.Text, " ("); i > 0 && callee.Text[:i] != "void" {
				return callee.Text[:i]
			}
		}
	case Unary:
		t := f.TypeOf(e.Kids[0])
		switch e.Text {
		case "*":
			if strings.HasSuffix(t, "*") {
				return strings.TrimRight(t[:len(t)-1], " ")
			}
		case "&":
			if strings.HasSuffix(t, "*") {
				return t + "*"
			}
			return t + " *"
		}
	case Index:
		if v := f.array(e.Kids[0]); v != nil && Pointer(v.Type) {
			return v.Type // an element of an array of pointers is one of them
		}
		if t := f.TypeOf(e.Kids[0]); strings.HasSuffix(t, "*") {
			return strings.TrimRight(t[:len(t)-1], " ")
		} else if t != "int" {
			return t
		}
	case Binary:
		if e.Assigns() {
			return f.TypeOf(e.Kids[0])
		}
		if e.Text == "+" || e.Text == "-" {
			if t := f.TypeOf(e.Kids[0]); strings.HasSuffix(t, "*") {
				return t
			}
		}
	case Cond:
		return f.TypeOf(e.Kids[1])
	case Post:
		return f.TypeOf(e.Kids[0])
	}
	return "int"
}

// array is the declaration of a global or a member that e names, when that is an array of one dimension.
func (f *File) array(e *Expr) *Var {
	var v *Var
	switch e.Op {
	case Name:
		if f.local(f.Func.Body, e.Text) != nil {
			return nil
		}
		for _, it := range f.Items {
			if it.Kind == Global && it.V.Name == e.Text {
				v = &it.V
			}
		}
	case Arrow, Dot:
		v = f.Member(f.TypeOf(e.Kids[0]), e.Text)
	}
	if v == nil || strings.Count(v.Suffix, "[") != 1 {
		return nil
	}
	return v
}

// Member finds a member of the structure that a type names, through a pointer or not.
func (f *File) Member(ty, name string) *Var {
	tag := strings.TrimPrefix(strings.TrimRight(ty, "* "), "struct ")
	for _, it := range f.Items {
		if it.Kind != Struct || strings.Fields(it.Head)[1] != tag {
			continue
		}
		for i := range it.Members {
			if it.Members[i].Name == name {
				return &it.Members[i]
			}
		}
	}
	return nil
}

// method finds the declaration of a member function, read as a prototype.
func (f *File) method(ty, name string) *Item {
	tag := strings.TrimPrefix(strings.TrimRight(ty, "* "), "struct ")
	for _, it := range f.Items {
		if it.Kind != Struct || strings.Fields(it.Head)[1] != tag {
			continue
		}
		for _, m := range it.Members {
			i := strings.Index(m.Raw, name+"(")
			if i > 0 {
				ret := strings.TrimSpace(strings.TrimPrefix(m.Raw[:i], "virtual "))
				return &Item{Kind: Proto, Ret: ret, V: Var{Name: name}, Text: m.Raw[i+len(name):] + ";"}
			}
		}
	}
	return nil
}

func (f *File) local(l []*Stmt, name string) *Stmt {
	for _, s := range l {
		if s.Kind == Decl && s.Label == name {
			return s
		}
		for _, in := range [][]*Stmt{s.Body, s.Else} {
			if d := f.local(in, name); d != nil {
				return d
			}
		}
	}
	return nil
}

// ParamTypes are the types of a prototype's parameters, names left out.
func (it *Item) ParamTypes() []string {
	text := strings.TrimSuffix(strings.TrimSpace(it.Text), ";")
	text = strings.TrimSuffix(strings.TrimPrefix(text, "("), ")")
	if text == "" || text == "void" {
		return nil
	}
	var out []string
	depth, from := 0, 0
	for i := 0; i <= len(text); i++ {
		switch {
		case i == len(text) || text[i] == ',' && depth == 0:
			out = append(out, strings.TrimSpace(text[from:i]))
			from = i + 1
		case text[i] == '(':
			depth++
		case text[i] == ')':
			depth--
		}
	}
	if n := len(out); out[n-1] == "..." {
		out = out[:n-1]
	}
	return out
}

// Packed reports whether a structure of the file has a member that lies where only a packed structure has it: every other
// Member stands at a multiple of its size. The members have to spell out every gap, as the ones of a draft do.
func (f *File) Packed() bool {
	for _, it := range f.Items {
		if it.Kind != Struct {
			continue
		}
		at := 0
		for _, m := range it.Members {
			size := 4
			switch strings.TrimPrefix(m.Type, "unsigned ") {
			case "":
				continue // a member function
			case "char":
				size = 1
			case "short":
				size = 2
			}
			if strings.Contains(m.Suffix, ":") {
				at = 0
				break
			}
			if at%size != 0 {
				return true
			}
			n := 1
			if i := strings.IndexByte(m.Suffix, '['); i >= 0 {
				n, _ = strconv.Atoi(strings.TrimRight(m.Suffix[i+1:], "]"))
			}
			at += n * size
		}
	}
	return false
}

// Pointer reports whether a type is a pointer.
func Pointer(ty string) bool { return strings.HasSuffix(ty, "*") }

// Convert puts the casts into the function that C++ needs where a pointer meets another type: in an assignment, an argument,
// a returned value, a comparison and an operation on numbers.
func (f *File) Convert() {
	to := func(e *Expr, want string) *Expr {
		have := f.TypeOf(e)
		if have == want || !Pointer(have) && !Pointer(want) || want == "void" || strings.Contains(want, "(") {
			return e
		}
		if e.Op == Number && e.Text == "0" {
			return e
		}
		for e.Op == Cast && (e.Text == "int" || Pointer(e.Text) && Pointer(want)) && Pointer(f.TypeOf(e.Kids[0])) {
			e = e.Kids[0] // a cast that the new one makes needless
			if f.TypeOf(e) == want {
				return e
			}
		}
		if have = f.TypeOf(e); have != "int" && have != "unsigned int" && !Pointer(have) || !Pointer(want) && want != "int" && want != "unsigned int" {
			e = &Expr{Op: Cast, Text: "int", Kids: []*Expr{e}}
		}
		if want == f.TypeOf(e) {
			return e
		}
		return &Expr{Op: Cast, Text: want, Kids: []*Expr{e}}
	}
	params := func(callee *Expr, n int) []string {
		switch callee.Op {
		case Name:
			if callee.Text == f.Func.Name {
				var out []string
				for _, p := range f.Func.Params {
					out = append(out, p.Type)
				}
				return out
			}
			var first []string
			for _, it := range f.Items { // one name can be declared for several numbers of arguments
				if it.Kind == Proto && it.V.Name == callee.Text {
					if p := it.ParamTypes(); len(p) == n {
						return p
					} else if first == nil {
						first = p
					}
				}
			}
			return first
		case Arrow, Dot:
			if m := f.method(f.TypeOf(callee.Kids[0]), callee.Text); m != nil {
				return m.ParamTypes()
			}
		case Cast:
			if i := strings.Index(callee.Text, "*)("); i > 0 {
				return (&Item{Text: callee.Text[i+2:]}).ParamTypes()
			}
		}
		return nil
	}
	var expr func(e *Expr)
	expr = func(e *Expr) {
		if e == nil {
			return
		}
		for _, k := range e.Kids {
			expr(k)
		}
		switch e.Op {
		case Call:
			for i, want := range params(e.Kids[0], len(e.Kids)-1) {
				if i+1 < len(e.Kids) {
					e.Kids[i+1] = to(e.Kids[i+1], want)
				}
			}
		case Binary:
			a, b := f.TypeOf(e.Kids[0]), f.TypeOf(e.Kids[1])
			switch e.Text {
			case "=":
				e.Kids[1] = to(e.Kids[1], a)
			case "&&", "||", ",":
			case "==", "!=", "<", ">", "<=", ">=":
				if Pointer(a) && !Pointer(b) {
					e.Kids[0] = to(e.Kids[0], "int")
					if e.Kids[1].Op == Number && e.Kids[1].Text == "0" && (e.Text == "==" || e.Text == "!=") {
						e.Kids[0] = uncastInt(e.Kids[0])
					}
				} else if Pointer(b) {
					e.Kids[1] = to(e.Kids[1], a)
				}
			default:
				for i, t := range []string{a, b} {
					if Pointer(t) && t != "char *" {
						e.Kids[i] = to(e.Kids[i], "int")
					}
				}
			}
		case Unary:
			if t := f.TypeOf(e.Kids[0]); Pointer(t) && (e.Text == "-" || e.Text == "~") {
				e.Kids[0] = to(e.Kids[0], "int")
			}
		}
	}
	var walk func(l []*Stmt)
	walk = func(l []*Stmt) {
		for _, s := range l {
			expr(s.Init)
			expr(s.E)
			expr(s.Step)
			switch {
			case s.Kind == Return && s.E != nil:
				s.E = to(s.E, f.Func.Ret)
			case s.Kind == Decl && s.E != nil:
				s.E = to(s.E, s.Type)
			case s.Kind == Switch && Pointer(f.TypeOf(s.E)):
				s.E = to(s.E, "int")
			}
			walk(s.Body)
			walk(s.Else)
		}
	}
	walk(f.Func.Body)
}

func uncastInt(e *Expr) *Expr {
	if e.Op == Cast && e.Text == "int" {
		return e.Kids[0]
	}
	return e
}
