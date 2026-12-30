package foreign

import (
	"sort"
	"strconv"
	"strings"
)

// Signature is what a header says about the function at an address, in the decompiler's own type names.
type Signature struct {
	Address    uint32
	Convention string // __cdecl, __stdcall, __fastcall or __thiscall
	Result     string
	Params     []string // without a method's object
}

// Signatures are the functions of h that are named after their address and take and give only plain values and pointers.
func (h *Header) Signatures() []Signature {
	var out []Signature
	for name, p := range h.protos {
		if len(name) < 8 {
			continue
		}
		at, err := strconv.ParseUint(name[len(name)-8:], 16, 32)
		if err != nil {
			continue
		}
		s := Signature{Address: uint32(at), Convention: "__cdecl"}
		var ret []token
		for _, t := range p.ret {
			if strings.HasPrefix(t.text, "__") && t.text != "__int64" {
				s.Convention = t.text
			} else {
				ret = append(ret, t)
			}
		}
		if p.this != "" {
			s.Convention = "__thiscall"
		}
		var ok bool
		if s.Result, ok = core(ret); !ok {
			continue
		}
		for _, a := range p.params {
			c, known := core(a)
			if !known {
				ok = false
				break
			}
			if c != "void" {
				s.Params = append(s.Params, c)
			}
		}
		if ok {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

// core is a type as the decompiler knows it. A structure passed by value has none.
func core(l []token) (string, bool) {
	stars, unsigned, base := 0, false, ""
	for _, t := range l {
		switch t.text {
		case "*", "&":
			stars++
		case "unsigned":
			unsigned = true
		case "const", "signed", "struct", "class", "union", "volatile":
		default:
			if base == "" || base == "int" {
				base = t.text
			}
		}
	}
	kind := map[string]string{"": "int4", "int": "int4", "long": "int4", "short": "int2", "char": "char", "void": "void",
		"bool": "bool", "float": "float4", "double": "float8"}[base]
	if unsigned {
		kind = map[string]string{"int4": "uint4", "int2": "uint2", "char": "uint1"}[kind]
	}
	switch {
	case stars == 0:
		return kind, kind != ""
	case kind == "":
		kind = "void"
	}
	return kind + " " + strings.Repeat("*", stars), true
}
