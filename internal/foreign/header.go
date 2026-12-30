package foreign

import (
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/draft"
)

// aggregate is a structure or a union with its members as written.
type aggregate struct {
	kind string
	body []token
}

// proto is a function's declaration without the names of its parameters.
type proto struct {
	ret    []token // with the calling convention
	params [][]token
	this   string // the class of a __thiscall function, whose first parameter is left out of params
}

// Header is what the project's header declares.
type Header struct {
	// Unknown takes a function that has values without a source, for a first draft.
	Unknown bool
	// Family is the compiler family of the target, "borland" or "msvc"; the rules of one family apply only under it.
	Family string
	// System reports a type that a system header declares, which a source must not declare again.
	System     func(name string) bool
	alias      map[string][]token
	aggregates map[string]*aggregate
	opaque     map[string]string // declared, never defined: "struct" or "union"
	enums      map[string]string
	pointers   map[string][]token // types of pointers to functions
	protos     map[string]*proto
	globals    map[string][]token
	imported   map[string][]*draft.ImportedFunction // by Class::Method, or by the name of a function of no class
}

// scalars are the names that decompilers give plain types.
var scalars = map[string]string{"uint": "unsigned int", "ushort": "unsigned short", "uchar": "unsigned char", "byte": "unsigned char",
	"sbyte": "char", "ulong": "unsigned int", "undefined": "char", "undefined1": "char", "undefined2": "short", "undefined4": "int",
	"undefined8": "__int64", "longlong": "__int64", "ulonglong": "unsigned __int64", "code": "int", "size_t": "unsigned int",
	"wchar_t": "unsigned short", "int8_t": "char", "uint8_t": "unsigned char", "int16_t": "short", "uint16_t": "unsigned short",
	"int32_t": "int", "uint32_t": "unsigned int", "int64_t": "__int64", "uint64_t": "unsigned __int64", "float10": "double",
	"word": "unsigned short", "dword": "unsigned int", "CHAR": "char", "UCHAR": "unsigned char",
	"HMODULE": "void *", "HINSTANCE": "void *", "HANDLE": "void *", "BOOL": "int", "DWORD": "unsigned int", "UINT": "unsigned int", "va_list": "char *",
	"LPSTR": "char *", "LPCSTR": "char *",
	"int1": "char", "int2": "short", "int4": "int", "int8": "__int64", "uint1": "unsigned char", "uint2": "unsigned short",
	"uint4": "unsigned int", "uint8": "unsigned __int64", "xunknown1": "char", "xunknown2": "short", "xunknown4": "int",
	"xunknown8": "__int64", "float4": "float", "float8": "double"}

var ignored = map[string]bool{"noreturn": true, "__noreturn": true, "inline": true, "__inline": true}

// NewHeader reads a header. A declaration that it does not understand is left out: only the functions that need it
// suffer.
func NewHeader(src string) *Header {
	h := &Header{alias: map[string][]token{}, aggregates: map[string]*aggregate{}, opaque: map[string]string{}, enums: map[string]string{},
		pointers: map[string][]token{}, protos: map[string]*proto{}, globals: map[string][]token{}}
	for name, plain := range scalars {
		h.alias[name] = lex(plain)
	}
	var decls [][]token
	l := lex(src)
	depth, from := 0, 0
	for i, t := range l {
		if t.kind == 's' {
			switch t.text {
			case "{", "(", "[":
				depth++
			case "}", ")", "]":
				depth--
			case ";":
				if depth == 0 {
					decls = append(decls, l[from:i])
					from = i + 1
				}
			}
		}
	}
	for _, d := range decls {
		h.types(d)
	}
	for _, d := range decls {
		h.names(d)
	}
	for i, t := range l { // one that the header only points to
		if tagged(t) && i+1 < len(l) && l[i+1].kind == 'a' && h.opaque[l[i+1].text] == "" && h.alias[l[i+1].text] == nil {
			h.opaque[l[i+1].text] = t.text
		}
	}
	for n := range h.aggregates {
		delete(h.opaque, n)
	}
	return h
}

func tagged(t token) bool { return t.text == "struct" || t.text == "union" }

func (h *Header) types(d []token) {
	isType := len(d) > 0 && d[0].text == "typedef"
	if isType {
		d = d[1:]
	}
	if len(d) < 2 {
		return
	}
	open := -1
	for i, t := range d {
		if t.text == "{" {
			open = i
			break
		}
		if t.text == "(" {
			break
		}
	}
	switch {
	case d[0].text == "enum":
		if open < 0 {
			if isType && d[len(d)-1].kind == 'a' {
				h.alias[d[len(d)-1].text] = lex("int")
			}
			return
		}
		end := closing(d, open)
		if end < 0 {
			return
		}
		next := int64(0)
		for _, e := range list(d[open+1 : end]) {
			if len(e) == 0 {
				continue
			}
			if len(e) > 2 {
				if v, err := strconv.ParseInt(strings.TrimSuffix(text(e[2:]), "U"), 0, 64); err == nil {
					next = v
				}
			}
			h.enums[e[0].text] = strconv.FormatInt(next, 10)
			next++
		}
		for _, t := range append([]token{d[1]}, d[end+1:]...) {
			if t.kind == 'a' {
				h.alias[t.text] = lex("int")
			}
		}
	case tagged(d[0]) && open >= 0:
		end := closing(d, open)
		if end < 0 {
			return
		}
		name := d[1].text
		if open == 1 {
			if end+1 >= len(d) {
				return
			}
			name = d[end+1].text
		} else if isType && end+1 < len(d) && d[end+1].kind == 'a' && d[end+1].text != name {
			h.alias[d[end+1].text] = []token{{name, 'a'}}
		}
		h.aggregates[name] = &aggregate{d[0].text, d[open+1 : end]}
	case tagged(d[0]) && isType:
		tag := d[1].text
		h.opaque[tag] = d[0].text
		for _, x := range list(d[2:]) {
			if len(x) == 0 || x[len(x)-1].kind != 'a' {
				continue
			}
			to := []token{{tag, 'a'}}
			for range x[:len(x)-1] {
				to = append(to, token{"*", 's'})
			}
			if n := x[len(x)-1].text; n != tag {
				h.alias[n] = to
			}
		}
	case isType:
		for i, t := range d {
			if t.text == "*" && i > 0 && (d[i-1].text == "(" || strings.HasPrefix(d[i-1].text, "__")) && i+2 < len(d) && d[i+2].text == ")" {
				h.pointers[d[i+1].text] = d
				return
			}
			if t.text == "(" {
				return
			}
		}
		if n := d[len(d)-1]; n.kind == 'a' && scalars[n.text] == "" {
			h.alias[n.text] = d[:len(d)-1]
		}
	}
}

// plain writes the types of l without aliases, "struct" and words that say nothing. A name counts as a type where one
// can stand.
func (h *Header) plain(l []token) []token { return h.plainBut(l, nil) }

// plainBut leaves the names of variables alone, which can have that of a type.
func (h *Header) plainBut(l []token, variables map[string]bool) []token {
	for range 6 {
		var out []token
		changed := false
		for i, t := range l {
			if t.kind == 'a' && !member(l, i) {
				if ignored[t.text] || (tagged(t) && i+2 < len(l) && l[i+1].kind == 'a' && l[i+2].text != "{") {
					changed = true
					continue
				}
				if i+1 < len(l) && l[i+1].text == "*" && (t.text == "code" || strings.HasSuffix(t.text, "_fn") && h.pointers[t.text] == nil && h.alias[t.text] == nil) && !variables[t.text] {
					out = append(out, token{anyFunction, 'a'}, token{"", 'x'}) // the star is part of that type
					changed = true
					continue
				}
				typed := i+1 >= len(l) || l[i+1].kind == 'a' || l[i+1].text == "*" || l[i+1].text == ")" || l[i+1].text == "," || l[i+1].text == "(" && i+2 < len(l) && l[i+2].text == "*"
				if i > 0 && l[i-1].kind == 'a' && !qualifier[l[i-1].text] {
					typed = false // it is what is declared
				}
				if i > 0 && l[i-1].text == "*" && (i+1 >= len(l) || l[i+1].text == ")" || l[i+1].text == ",") {
					typed = false
				}
				if variables[t.text] && (i+2 >= len(l) || l[i+1].text != "*" || l[i+2].text != ")") {
					typed = false
				}
				if to := h.alias[t.text]; to != nil && typed {
					out = append(out, to...)
					changed = true
					continue
				}
			}
			if n := len(out); n > 0 && out[n-1].kind == 'x' {
				out = out[:n-1]
				if t.text == "*" {
					continue
				}
			}
			out = append(out, t)
		}
		l = out
		if !changed {
			break
		}
	}
	for i := 0; i+1 < len(l); i++ { // an alias of an unsigned type behind "unsigned"
		if l[i].text == "unsigned" && l[i+1].text == "unsigned" {
			l = append(l[:i:i], l[i+1:]...)
		}
	}
	return l
}

// anyFunction is the type of a pointer to a function of which only that is known.
const anyFunction = "function_pointer"

var qualifier = map[string]bool{"const": true, "volatile": true, "unsigned": true, "signed": true, "extern": true, "static": true,
	"return": true, "else": true, "case": true, "do": true, "goto": true, "struct": true, "union": true, "__cdecl": true, "__stdcall": true, "__fastcall": true, "__thiscall": true}

var plainWords = map[string]bool{"int": true, "char": true, "short": true, "void": true, "float": true, "double": true, "unsigned": true,
	"signed": true, "__int64": true, "long": true, "bool": true}

func (h *Header) names(d []token) {
	if len(d) < 2 || d[0].text == "typedef" || tagged(d[0]) && len(d) == 2 {
		return
	}
	for i, t := range d {
		switch t.text {
		case "{", "=":
			return
		case "(":
			end := closing(d, i)
			if i < 2 || d[i-1].kind != 'a' || end != len(d)-1 {
				return
			}
			h.protos[d[i-1].text] = h.prototype(d[:i-1], d[i+1:end])
			return
		}
	}
	if d[0].text == "extern" {
		at := len(d) - 1
		for at > 0 && d[at].text == "]" {
			for at > 0 && d[at].text != "[" {
				at--
			}
			at--
		}
		if at > 0 && d[at].kind == 'a' {
			h.globals[d[at].text] = h.plain(d)
		}
	}
}

func (h *Header) prototype(ret, params []token) *proto {
	p := &proto{}
	this := false
	for _, t := range h.plain(ret) {
		if t.text == "__thiscall" {
			this = true
		} else if t.text != "extern" {
			p.ret = append(p.ret, t)
		}
	}
	for i, a := range list(params) {
		a = h.unnamed(h.plain(a))
		if i == 0 && this {
			p.this = "This"
			if len(a) == 2 && a[1].text == "*" && h.aggregates[a[0].text] != nil {
				p.this = a[0].text
			}
			continue
		}
		p.params = append(p.params, a)
	}
	return p
}

// unnamed is a parameter without its name.
func (h *Header) unnamed(a []token) []token {
	array := false
	for i, t := range a {
		if t.text == "[" {
			a, array = a[:i], true
			break
		}
	}
	if n := len(a); n > 1 && a[n-1].kind == 'a' && !plainWords[a[n-1].text] {
		a = a[:n-1]
	}
	if array {
		a = append(a[:len(a):len(a)], token{"*", 's'})
	}
	return a
}
