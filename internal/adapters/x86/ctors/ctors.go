// Package ctors reads the commonest Visual C++ constructor of a derived class from its instructions alone, and writes
// first candidate sources for it.
//
// The shape is:
//
//	push esi; mov esi,ecx; [pushes]; call base; [stores to esi+d]; mov eax,esi; pop esi; ret [N]
//
// that is, this kept in esi, one call on this (the base constructor, with its arguments), then the fields set (the
// first of them is usually the table of virtual functions), and this returned. The call target and every global are
// named by address, so the gate checks each one.
package ctors

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/wrappers"
)

// Store is one field set after the call: Width bytes at Offset from this, to Value.
type Store struct {
	Offset int
	Width  int
	Value  wrappers.Arg
}

// Ctor is what Read found.
type Ctor struct {
	// Target is the call's target; Args are its arguments in source order.
	Target uint32
	Args   []wrappers.Arg
	// Params is the number of the constructor's own int parameters, from its final ret N.
	Params int
	// Stores are the fields set after the call, in the order of the code.
	Stores []Store
}

// Read decodes code, the whole function at va. where says where an address lies, as for wrappers.Read. The reason is
// "" when code has the shape, and otherwise says in a few words why not.
func Read(code []byte, va uint32, where func(uint32) wrappers.Where) (Ctor, string) {
	var c Ctor
	regs := map[x86asm.Reg]wrappers.Arg{}
	var pushes []wrappers.Arg
	saved, kept, called, returned, popped := false, false, false, false, false
	ecxThis := true // ecx holds this: at entry, and again after mov ecx,esi
	depth, at, maxParam := 0, 0, -1
	constant := func(v x86asm.Imm) (wrappers.Arg, bool) {
		switch u := uint32(int32(v)); where(u) { //nolint:gosec // G115: a 32-bit immediate
		case wrappers.InData:
			return wrappers.Arg{Kind: wrappers.ArgAddress, Address: u}, true
		case wrappers.InCode:
			return wrappers.Arg{}, false // the address of code
		}
		return wrappers.Arg{Kind: wrappers.ArgConst, Value: int64(int32(v))}, true //nolint:gosec // G115: signed
	}
	memory := func(m x86asm.Mem) (wrappers.Arg, bool) {
		switch {
		case m.Index != 0 || m.Segment != 0:
		case m.Base == x86asm.ESP:
			d := int(m.Disp) - 4 - depth
			if d >= 0 && d%4 == 0 {
				if d/4 > maxParam {
					maxParam = d / 4
				}
				return wrappers.Arg{Kind: wrappers.ArgParam, Param: d / 4}, true
			}
		case m.Base == 0 && m.Disp > 0 && m.Disp <= 0xffffffff && where(uint32(m.Disp)) == wrappers.InData: //nolint:gosec // G115: range checked
			return wrappers.Arg{Kind: wrappers.ArgGlobal, Address: uint32(m.Disp)}, true //nolint:gosec // G115: range checked
		}
		return wrappers.Arg{}, false
	}
	field := func(m x86asm.Mem) (int, bool) {
		return int(m.Disp), m.Base == x86asm.ESI && m.Index == 0 && m.Segment == 0 && m.Disp >= 0 && m.Disp < 0x10000
	}
	store := func(m x86asm.Mem, width int, v wrappers.Arg) string {
		off, ok := field(m)
		if !ok {
			return "a store that is not to a field of this"
		}
		if !called || !kept {
			return "a store before the call"
		}
		for _, s := range c.Stores {
			if off < s.Offset+s.Width && s.Offset < off+width {
				return "a field stored twice"
			}
		}
		c.Stores = append(c.Stores, Store{Offset: off, Width: width, Value: v})
		return ""
	}
	for at < len(code) {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return Ctor{}, "an instruction that does not decode"
		}
		next := at + inst.Len
		why := ""
		dst, toReg := inst.Args[0].(x86asm.Reg)
		dstMem, toMem := inst.Args[0].(x86asm.Mem)
		switch {
		case returned && !popped && inst.Op == x86asm.POP && dst == x86asm.ESI:
			popped, depth = true, depth-4
		case popped && inst.Op == x86asm.RET && next == len(code):
			if n, isImm := inst.Args[0].(x86asm.Imm); isImm {
				c.Params = int(n) / 4
			}
		case popped || returned:
			why = "more after this is returned"
		case !saved && inst.Op == x86asm.PUSH && dst == x86asm.ESI:
			saved, depth = true, depth+4
		case saved && !kept && ecxThis && inst.Op == x86asm.MOV && dst == x86asm.ESI && inst.Args[1] == x86asm.ECX:
			kept = true
		case kept && !called && inst.Op == x86asm.MOV && dst == x86asm.ECX && inst.Args[1] == x86asm.ESI:
			ecxThis = true // this put back for the call
			delete(regs, x86asm.ECX)
		case kept && inst.Op == x86asm.XOR && toReg && inst.Args[1] == dst &&
			dst != x86asm.ESI && dst != x86asm.ESP && dst != x86asm.EBP:
			regs[dst] = wrappers.Arg{Kind: wrappers.ArgConst} // a zeroed register
			if dst == x86asm.ECX && !called {
				ecxThis = false
			}
		case called && inst.Op == x86asm.MOV && dst == x86asm.EAX && inst.Args[1] == x86asm.ESI:
			returned = true
		case inst.Op == x86asm.MOV && toReg:
			if dst == x86asm.ESI || dst == x86asm.ESP || dst == x86asm.EBP {
				why = "this changed"
				break
			}
			if dst == x86asm.ECX && !called {
				ecxThis = false // ecx carries an argument; the call needs mov ecx,esi first
			}
			var a wrappers.Arg
			ok := false
			switch v := inst.Args[1].(type) {
			case x86asm.Imm:
				a, ok = constant(v)
			case x86asm.Mem:
				a, ok = memory(v)
			}
			if !ok {
				why = "a load of something other than a parameter, a global or a constant"
				break
			}
			regs[dst] = a
		case inst.Op == x86asm.MOV && toMem:
			switch v := inst.Args[1].(type) {
			case x86asm.Imm:
				a, ok := constant(v)
				if !ok {
					why = "a store of a code address"
					break
				}
				why = store(dstMem, inst.MemBytes, a)
			case x86asm.Reg:
				a, ok := regs[v]
				if !ok || inst.MemBytes != 4 {
					why = "a store of a register not loaded here"
					break
				}
				why = store(dstMem, 4, a)
			default:
				why = "a store of something else"
			}
		case (inst.Op == x86asm.AND || inst.Op == x86asm.OR) && toMem:
			v, isImm := inst.Args[1].(x86asm.Imm)
			switch {
			case !isImm:
				why = "a store of something else"
			case inst.Op == x86asm.AND && v == 0:
				why = store(dstMem, inst.MemBytes, wrappers.Arg{Kind: wrappers.ArgConst})
			case inst.Op == x86asm.OR && int32(v) == -1: //nolint:gosec // G115: an immediate
				why = store(dstMem, inst.MemBytes, wrappers.Arg{Kind: wrappers.ArgConst, Value: -1})
			default:
				why = "a store of something else"
			}
		case saved && !called && inst.Op == x86asm.PUSH:
			var a wrappers.Arg
			ok := false
			switch v := inst.Args[0].(type) {
			case x86asm.Imm:
				a, ok = constant(v)
			case x86asm.Mem:
				a, ok = memory(v)
			case x86asm.Reg:
				a, ok = regs[v]
			}
			if !ok {
				why = "a push of something other than a parameter, a global or a constant"
				break
			}
			pushes, depth = append(pushes, a), depth+4
		case kept && !called && inst.Op == x86asm.CALL:
			rel, isRel := inst.Args[0].(x86asm.Rel)
			if !isRel {
				why = "an indirect call"
				break
			}
			if !ecxThis {
				why = "this changed"
				break
			}
			c.Target = va + uint32(next) + uint32(int32(rel)) //nolint:gosec // G115: a 32-bit displacement
			called, depth = true, depth-4*len(pushes)         // a member call pops its own arguments
		case inst.Op == x86asm.CALL:
			why = "a second call, or a call before this is kept"
		default:
			why = "an instruction of another kind: " + strings.ToLower(inst.Op.String())
		}
		if why != "" {
			return Ctor{}, why
		}
		at = next
	}
	switch {
	case !saved || !kept:
		return Ctor{}, "this is not kept in esi"
	case !called:
		return Ctor{}, "no call"
	case !returned || !popped || at != len(code) || code[len(code)-1] != 0xc3 && code[len(code)-3] != 0xc2:
		return Ctor{}, "this is not returned"
	case maxParam >= c.Params:
		return Ctor{}, "a parameter beyond those its ret pops"
	}
	for i := len(pushes) - 1; i >= 0; i-- {
		c.Args = append(c.Args, pushes[i])
	}
	return c, ""
}

// Candidate is one source form under one switch set.
type Candidate struct {
	Ctor Ctor
	// Form names the way the function is written; Flags is the switch set.
	Form, Flags string
	order       []int // the stores in source order, as indexes into Ctor.Stores; nil is the order of the code
}

// maxOrders bounds how many orders of the parameter stores Candidates tries beyond the code's own.
const maxOrders = 24

// Candidates returns the forms to try, in order, each under every switch set. Each is a member function of a struct that
// calls the base by its address, sets the fields and returns this; the forms differ only in the order of the stores,
// which the compiler's scheduling of the loads can hide:
//   - the order of the code;
//   - the order of the offsets, as a member initializer list would set them;
//   - every other order of the stores of parameters, each in the places the code gives parameter stores, up to maxOrders
//     of them, the others kept where they are.
//
// An order that gives a body already listed is left out.
func Candidates(c Ctor, sets []string) []Candidate {
	code := make([]int, len(c.Stores))
	for i := range code {
		code[i] = i
	}
	byOffset := append([]int(nil), code...)
	sort.SliceStable(byOffset, func(i, j int) bool { return c.Stores[byOffset[i]].Offset < c.Stores[byOffset[j]].Offset })
	type form struct {
		name  string
		order []int
	}
	forms := []form{{"member returning this", nil}, {"member returning this with the fields in order", byOffset}}
	var places []int // where the code stores a parameter
	for i, s := range c.Stores {
		if s.Value.Kind == wrappers.ArgParam {
			places = append(places, i)
		}
	}
	perm := append([]int(nil), places...)
	for n := 0; n < maxOrders && nextPermutation(perm); n++ {
		order := append([]int(nil), code...)
		for k, at := range places {
			order[at] = perm[k]
		}
		names := make([]string, len(order))
		for k, i := range order {
			names[k] = fmt.Sprintf("%02x", c.Stores[i].Offset)
		}
		forms = append(forms, form{"member returning this with the stores in order " + strings.Join(names, " "), order})
	}
	var out []Candidate
	seen := map[string]bool{}
	for _, f := range forms {
		order := f.order
		if order == nil {
			order = code
		}
		key := fmt.Sprint(order)
		if seen[key] {
			continue
		}
		seen[key] = true
		for _, flags := range sets {
			out = append(out, Candidate{Ctor: c, Form: f.name, Flags: flags, order: f.order})
		}
	}
	return out
}

// nextPermutation steps p to the next permutation in lexicographic order and reports whether there was one. The first
// call on a list in the code's order (ascending) gives the second order; the last order wraps to nothing.
func nextPermutation(p []int) bool {
	i := len(p) - 2
	for i >= 0 && p[i] >= p[i+1] {
		i--
	}
	if i < 0 {
		return false
	}
	j := len(p) - 1
	for p[j] <= p[i] {
		j--
	}
	p[i], p[j] = p[j], p[i]
	for l, r := i+1, len(p)-1; l < r; l, r = l+1, r-1 {
		p[l], p[r] = p[r], p[l]
	}
	return true
}

// value is the source text of an argument or a stored value.
func value(a wrappers.Arg) string {
	switch a.Kind {
	case wrappers.ArgGlobal:
		return fmt.Sprintf("g_%08x", a.Address)
	case wrappers.ArgAddress:
		return fmt.Sprintf("&g_%08x", a.Address)
	case wrappers.ArgParam:
		return fmt.Sprintf("p%d", a.Param)
	}
	return fmt.Sprintf("%d", a.Value)
}

// fieldType is the type of a field of width bytes that is set to v.
func fieldType(width int, v wrappers.Arg) string {
	switch {
	case width == 1:
		return "char"
	case width == 2:
		return "short"
	case v.Kind == wrappers.ArgAddress:
		return "int*"
	}
	return "int"
}

// Render writes the candidate as the source of the function at address, size bytes long.
func (c Candidate) Render(address uint32, size int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", address, c.Flags, size)
	globals := map[uint32]bool{}
	note := func(a wrappers.Arg) {
		if (a.Kind == wrappers.ArgGlobal || a.Kind == wrappers.ArgAddress) && !globals[a.Address] {
			globals[a.Address] = true
			fmt.Fprintf(&b, "extern int g_%08x;\n", a.Address)
		}
	}
	types := make([]string, 0, len(c.Ctor.Args))
	args := make([]string, 0, len(c.Ctor.Args))
	for _, a := range c.Ctor.Args {
		note(a)
		t := "int"
		if a.Kind == wrappers.ArgAddress {
			t = "int*"
		}
		types, args = append(types, t), append(args, value(a))
	}
	for _, s := range c.Ctor.Stores {
		note(s.Value)
	}
	stores := append([]Store(nil), c.Ctor.Stores...)
	sort.Slice(stores, func(i, j int) bool { return stores[i].Offset < stores[j].Offset })
	b.WriteString("\nstruct S\n{\n")
	end := 0
	for _, s := range stores {
		if s.Offset > end {
			fmt.Fprintf(&b, "    char pad_%02x[%d];\n", end, s.Offset-end)
		}
		fmt.Fprintf(&b, "    %s f_%02x;\n", fieldType(s.Width, s.Value), s.Offset)
		end = s.Offset + s.Width
	}
	params := make([]string, c.Ctor.Params)
	for i := range params {
		params[i] = fmt.Sprintf("int p%d", i)
	}
	target := fmt.Sprintf("fn_%08x", c.Ctor.Target)
	fmt.Fprintf(&b, "    void %s(%s);\n", target, strings.Join(types, ", "))
	fmt.Fprintf(&b, "    S* fn_%08x(%s);\n};\n\n", address, strings.Join(params, ", "))
	fmt.Fprintf(&b, "S* S::fn_%08x(%s)\n{\n", address, strings.Join(params, ", "))
	fmt.Fprintf(&b, "    %s(%s);\n", target, strings.Join(args, ", "))
	for k := range c.Ctor.Stores {
		s := c.Ctor.Stores[k]
		if c.order != nil {
			s = c.Ctor.Stores[c.order[k]]
		}
		fmt.Fprintf(&b, "    f_%02x = %s;\n", s.Offset, value(s.Value))
	}
	b.WriteString("    return this;\n}\n")
	return b.String()
}
