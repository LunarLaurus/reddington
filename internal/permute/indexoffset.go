package permute

import (
	"strconv"
	"strings"

	"reddington/internal/csrc"
)

// offsetToIndex: "*(T *)(x + n)" is "((T *)x)[n / sizeof(T)]". A decompiler writes a read at a distance from an address
// that is held in an int the first way; with the second the compiler keeps the distance in the instruction that reads.
func offsetToIndex(c *change) bool {
	sizes := map[string]int{"short *": 2, "unsigned short *": 2, "int *": 4, "unsigned int *": 4, "long *": 4,
		"char *": 1, "unsigned char *": 1}
	parts := func(e *csrc.Expr) (base *csrc.Expr, typ string, index int, ok bool) {
		if e.Op != csrc.Unary || e.Text != "*" || e.Kids[0].Op != csrc.Cast || sizes[e.Kids[0].Text] == 0 {
			return nil, "", 0, false
		}
		sum := e.Kids[0].Kids[0]
		if sum.Op != csrc.Binary || sum.Text != "+" {
			return nil, "", 0, false
		}
		base, num := sum.Kids[0], sum.Kids[1]
		if base.Op == csrc.Number {
			base, num = num, base
		}
		n, err := strconv.ParseInt(strings.TrimSpace(num.Text), 0, 32)
		size := sizes[e.Kids[0].Text]
		if num.Op != csrc.Number || err != nil || int(n)%size != 0 || base.Op != csrc.Name && base.Op != csrc.Arrow {
			return nil, "", 0, false
		}
		return base, e.Kids[0].Text, int(n) / size, true
	}
	var all []slot
	for _, s := range c.allSlots() {
		if _, _, _, ok := parts(*s.at); ok {
			all = append(all, s)
		}
	}
	if len(all) == 0 {
		return false
	}
	// every such place at once, or one of them
	if n := c.r.Intn(len(all) + 1); n < len(all) {
		all = all[n : n+1]
	}
	for _, s := range all {
		base, typ, index, _ := parts(*s.at)
		*s.at = &csrc.Expr{Op: csrc.Index, Kids: []*csrc.Expr{{Op: csrc.Cast, Text: typ, Kids: []*csrc.Expr{base}},
			csrc.Num(strconv.Itoa(index))}}
	}
	return true
}

// unusedLocal: Borland C++ keeps a frame slot for a local that nothing reads only when it is given a value where it is
// declared, and writes nothing to it. The code then reserves the slot and never uses it.
func unusedLocal(c *change) bool {
	const name = unusedName
	fn := c.f.Func
	if c.mentions(name) > 0 {
		return false
	}
	for _, s := range fn.Body {
		if s.Kind == csrc.Decl && s.Label == name {
			return false
		}
	}
	fn.Body = append([]*csrc.Stmt{{Kind: csrc.Decl, Type: "int", Label: name, E: csrc.Num("0")}}, fn.Body...)
	return true
}

// unusedName is the local that unusedLocal declares. tidy keeps it when it has a value.
const unusedName = "unused"

// calleeConvention makes a function that is called __stdcall, or takes that away. Which of the two it is shows only in
// whether the caller moves esp back after the call, and a draft takes every function for __cdecl.
func calleeConvention(c *change) bool {
	const word = " __stdcall"
	all := c.protos(func(it *csrc.Item) bool {
		return len(it.ParamTypes()) > 0 && !strings.Contains(it.Head, "__")
	})
	if len(all) == 0 {
		return false
	}
	it := all[c.r.Intn(len(all))]
	if ret, ok := strings.CutSuffix(it.Ret, word); ok {
		it.Ret = ret
	} else {
		it.Ret += word
	}
	return true
}
