// Package wrappers writes first candidates for the functions of an x86 program that only call one other function: they
// push their arguments (constants, a global's value or address, their own parameters), call, and return nothing, the
// call's value or a constant. Read takes the call's target and arguments from the decoded bytes; Candidates lists the
// plain C++ forms such a function could have been written in, under each switch set, and the gate decides. Every call
// target and global is named by its address (fn_XXXXXXXX, g_XXXXXXXX), so the gate checks each one. A function that uses
// its caller's frame (an exception unwind funclet), branches, or calls twice is left alone.
package wrappers

import (
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// ArgKind is what one pushed argument is.
type ArgKind int

// The kinds of argument.
const (
	ArgConst    ArgKind = iota // a constant
	ArgGlobal                  // the value of a global
	ArgAddress                 // the address of a global
	ArgParam                   // one of the function's own parameters
	ArgFunction                // the address of a function, pushed as a pointer to it (atexit's argument, a callback)
)

// Arg is one argument of the call, in source order.
type Arg struct {
	Kind    ArgKind
	Value   int64  // ArgConst
	Address uint32 // ArgGlobal, ArgAddress, ArgFunction
	Param   int    // ArgParam: the parameter's index
}

// Call is what the instructions of one wrapper say.
type Call struct {
	Target uint32
	Args   []Arg
	// Params is how many parameters the function uses: the highest index passed on, plus one.
	Params int
	// ReturnsConst says the function returns ReturnValue (ReturnWidth bytes) after the call.
	ReturnsConst bool
	ReturnValue  int64
	ReturnWidth  int
	// ArgBytes is N of a final ret N.
	ArgBytes int
	// This is the object of a member call when ecx holds it at the call (Visual C++'s thiscall): a global object
	// (ArgAddress), a global pointer (ArgGlobal) or a parameter (ArgParam). nil for a plain call.
	This *Arg
	// CalleePops says arguments were pushed and nothing cleaned them up after the call: the callee pops them itself
	// (__stdcall, as a Windows API is, or a thiscall member).
	CalleePops bool
}

// Where says where an address lies in the program.
type Where int

// The places an address can be.
const (
	Outside Where = iota
	InData
	InCode
)

// Read decodes code, the whole function at va. where says where an address lies: a pushed constant in the data is taken
// for a global's address, and one in the code (a callback) is refused. ok is false when the function is not a plain
// wrapper.
func Read(code []byte, va uint32, where func(uint32) Where) (Call, bool) {
	c, why := read(code, va, where)
	return c, why == ""
}

// Why says in a few words why Read refuses code, such as "a second call" or "before the call: test"; "" when Read
// accepts it. A census of the reasons over a program shows which shape a reader should take next.
func Why(code []byte, va uint32, where func(uint32) Where) string {
	_, why := read(code, va, where)
	return why
}

// hasCall says code decodes to at least one call.
func hasCall(code []byte) bool {
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 {
			return false
		}
		if inst.Op == x86asm.CALL {
			return true
		}
		at += inst.Len
	}
	return false
}

// read is Read with the reason for a refusal.
func read(code []byte, va uint32, where func(uint32) Where) (Call, string) {
	if !hasCall(code) {
		return Call{}, "no call"
	}
	isData := func(a uint32) bool { return where(a) == InData }
	var c Call
	var pushes []Arg
	regs := map[x86asm.Reg]Arg{}
	pushed := map[x86asm.Reg]bool{} // registers whose loaded value was pushed
	frame, called, cleaned, at := false, false, false, 0
	param := func(m x86asm.Mem) (Arg, bool) {
		switch {
		case m.Index != 0 || m.Segment != 0:
			return Arg{}, false
		case m.Base == 0 && m.Disp > 0 && m.Disp <= 0xffffffff && isData(uint32(m.Disp)): //nolint:gosec // G115: range checked
			return Arg{Kind: ArgGlobal, Address: uint32(m.Disp)}, true //nolint:gosec // G115: range checked
		case m.Base == x86asm.EBP && frame && m.Disp >= 8 && m.Disp%4 == 0:
			return Arg{Kind: ArgParam, Param: int(m.Disp-8) / 4}, true
		case m.Base == x86asm.ESP && !frame:
			d := int(m.Disp) - 4*len(pushes) - 4
			if d >= 0 && d%4 == 0 {
				return Arg{Kind: ArgParam, Param: d / 4}, true
			}
		}
		return Arg{}, false
	}
	constant := func(v x86asm.Imm) (Arg, bool) {
		switch u := uint32(int32(v)); where(u) { //nolint:gosec // G115: a 32-bit immediate
		case InData:
			return Arg{Kind: ArgAddress, Address: u}, true
		case InCode:
			return Arg{}, false // the address of code: a callback, not a constant
		}
		return Arg{Kind: ArgConst, Value: int64(int32(v))}, true //nolint:gosec // G115: a 32-bit immediate read as signed
	}
	for first := true; at < len(code); first = false {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return Call{}, "an instruction that does not decode"
		}
		next := at + inst.Len
		switch {
		case inst.Op == x86asm.PUSH && first && inst.Args[0] == x86asm.EBP:
			if mov, err := x86asm.Decode(code[next:], 32); err != nil || mov.Op != x86asm.MOV ||
				mov.Args[0] != x86asm.EBP || mov.Args[1] != x86asm.ESP {
				return Call{}, "a push of ebp without a frame"
			} else {
				frame, next = true, next+mov.Len
			}
		case inst.Op == x86asm.PUSH && !called:
			var a Arg
			var ok bool
			why := "a push of a register not loaded here"
			switch v := inst.Args[0].(type) {
			case x86asm.Imm:
				a, ok = constant(v)
				if u := uint32(int32(v)); where(u) == InCode { //nolint:gosec // G115: a 32-bit immediate
					a, ok = Arg{Kind: ArgFunction, Address: u}, true // a pointer to a function, named by its address
				}
			case x86asm.Mem:
				a, ok = param(v)
				why = "a push of the caller's frame or a field"
			case x86asm.Reg:
				a, ok = regs[v]
				pushed[v] = true
			}
			if !ok {
				return Call{}, why
			}
			pushes = append(pushes, a)
		case inst.Op == x86asm.MOV && !called:
			dst, isReg := inst.Args[0].(x86asm.Reg)
			if !isReg {
				return Call{}, "before the call: mov to memory"
			}
			var a Arg
			var ok bool
			why := "a load from a register"
			switch v := inst.Args[1].(type) {
			case x86asm.Imm:
				a, ok = constant(v)
				why = "a load of a code address"
			case x86asm.Mem:
				a, ok = param(v)
				why = "a load of the caller's frame or a field"
			}
			if !ok {
				return Call{}, why
			}
			regs[dst] = a
		case inst.Op == x86asm.CALL && !called:
			rel, isRel := inst.Args[0].(x86asm.Rel)
			if !isRel {
				return Call{}, "an indirect call"
			}
			c.Target = va + uint32(next) + uint32(int32(rel)) //nolint:gosec // G115: a 32-bit displacement
			called = true
			for r, a := range regs {
				switch {
				case pushed[r]:
				case r == x86asm.ECX && a.Kind != ArgConst:
					this := a // the object of a member call
					c.This = &this
				default:
					return Call{}, "a value left in a register" // the call reads it: not a call this reader can write
				}
			}
		case called && (inst.Op == x86asm.ADD && inst.Args[0] == x86asm.ESP ||
			inst.Op == x86asm.POP && (inst.Args[0] == x86asm.ECX || inst.Args[0] == x86asm.EDX)):
			cleaned = true // the caller's cleanup of the arguments
		case called && inst.Op == x86asm.POP && inst.Args[0] == x86asm.EBP && frame:
		case called && inst.Op == x86asm.MOV && (inst.Args[0] == x86asm.AL || inst.Args[0] == x86asm.EAX):
			v, isImm := inst.Args[1].(x86asm.Imm)
			if !isImm {
				return Call{}, "after the call: mov of a value"
			}
			c.ReturnsConst, c.ReturnValue, c.ReturnWidth = true, int64(int32(v)), 4 //nolint:gosec // G115: an immediate
			if inst.Args[0] == x86asm.AL {
				c.ReturnWidth = 1
			}
		case called && inst.Op == x86asm.XOR && inst.Args[0] == x86asm.EAX && inst.Args[1] == x86asm.EAX:
			c.ReturnsConst, c.ReturnValue, c.ReturnWidth = true, 0, 4
		case called && inst.Op == x86asm.RET && next == len(code):
			if n, isImm := inst.Args[0].(x86asm.Imm); isImm {
				c.ArgBytes = int(n)
			}
		default:
			return Call{}, refusal(inst, called)
		}
		at = next
	}
	if !called || at != len(code) || code[len(code)-1] != 0xc3 && (len(code) < 3 || code[len(code)-3] != 0xc2) {
		return Call{}, "the function does not end in ret"
	}
	for i := len(pushes) - 1; i >= 0; i-- {
		a := pushes[i]
		c.Args = append(c.Args, a)
		if a.Kind == ArgParam && a.Param+1 > c.Params {
			c.Params = a.Param + 1
		}
	}
	if c.This != nil && c.This.Kind == ArgParam && c.This.Param+1 > c.Params {
		c.Params = c.This.Param + 1
	}
	c.CalleePops = len(pushes) > 0 && !cleaned
	return c, ""
}

// refusal names an instruction the reader has no place for: a second call, or the instruction's mnemonic before or
// after the call, with "to memory" for a store.
func refusal(inst x86asm.Inst, called bool) string {
	if inst.Op == x86asm.CALL {
		return "a second call"
	}
	what := strings.ToLower(inst.Op.String())
	if _, isMem := inst.Args[0].(x86asm.Mem); isMem && inst.Op == x86asm.MOV {
		what += " to memory"
	}
	if called {
		return "after the call: " + what
	}
	return "before the call: " + what
}

// Candidate is one source form under one switch set.
type Candidate struct {
	Call Call
	// Form names the way the function is written; Flags is the switch set.
	Form, Flags string
	ret         string // the wrapper's return type
	passThrough bool   // return the call's value
	conv        string // "" or "__stdcall"
}

// Candidates lists every form for c, each under every switch set; the switch set is the inner order.
func Candidates(c Call, flagSets []string) []Candidate {
	type form struct {
		ret         string
		passThrough bool
	}
	var forms []form
	switch {
	case c.ReturnsConst && c.ReturnWidth == 1:
		forms = []form{{"char", false}, {"bool", false}, {"int", false}}
	case c.ReturnsConst:
		forms = []form{{"int", false}}
	default:
		forms = []form{{"void", false}, {"int", true}}
	}
	convs := []string{""}
	if c.ArgBytes > 0 {
		convs = append(convs, "__stdcall")
		if c.This == nil {
			// A member that passes its own this on to a member it calls: ecx is live from entry to the call, so the compiler
			// loads the parameters through the other registers, and the callee pops them.
			convs = append(convs, "member")
		}
	}
	var out []Candidate
	for _, f := range forms {
		for _, conv := range convs {
			name := f.ret
			if f.passThrough {
				name += " returning the call"
			}
			if conv != "" {
				name += " " + conv
			}
			for _, flags := range flagSets {
				out = append(out, Candidate{Call: c, Form: name, Flags: flags, ret: f.ret, passThrough: f.passThrough, conv: conv})
			}
		}
	}
	return out
}

// Render writes the candidate as the source of the function at address of size bytes.
func (c Candidate) Render(address uint32, size int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", address, c.Flags, size)
	globals := map[uint32]bool{}
	var types, args []string
	for _, a := range c.Call.Args {
		switch a.Kind {
		case ArgFunction:
			if !globals[a.Address] {
				fmt.Fprintf(&b, "extern void fn_%08x();\n", a.Address)
			}
			globals[a.Address] = true
			types, args = append(types, "void (*)()"), append(args, fmt.Sprintf("fn_%08x", a.Address))
		case ArgConst:
			types, args = append(types, "int"), append(args, fmt.Sprintf("%d", a.Value))
		case ArgGlobal:
			types, args = append(types, "int"), append(args, fmt.Sprintf("g_%08x", a.Address))
		case ArgAddress:
			types, args = append(types, "int*"), append(args, fmt.Sprintf("&g_%08x", a.Address))
		case ArgParam:
			types, args = append(types, "int"), append(args, fmt.Sprintf("p%d", a.Param))
		}
		if a.Kind == ArgGlobal || a.Kind == ArgAddress {
			if !globals[a.Address] {
				fmt.Fprintf(&b, "extern int g_%08x;\n", a.Address)
			}
			globals[a.Address] = true
		}
	}
	callee := "void"
	if c.passThrough {
		callee = "int"
	}
	target := fmt.Sprintf("fn_%08x", c.Call.Target)
	params := make([]string, c.Call.Params)
	for i := range params {
		params[i] = fmt.Sprintf("int p%d", i)
	}
	callee += " "
	if this := c.Call.This; this != nil {
		// A member call: the method is named by its address too, so the gate checks the target.
		fmt.Fprintf(&b, "struct S\n{\n    %s%s(%s);\n};\n", callee, target, strings.Join(types, ", "))
		switch this.Kind {
		case ArgAddress:
			fmt.Fprintf(&b, "extern S g_%08x;\n", this.Address)
			target = fmt.Sprintf("g_%08x.%s", this.Address, target)
		case ArgGlobal:
			fmt.Fprintf(&b, "extern S* g_%08x;\n", this.Address)
			target = fmt.Sprintf("g_%08x->%s", this.Address, target)
		case ArgParam:
			params[this.Param] = fmt.Sprintf("S* p%d", this.Param)
			target = fmt.Sprintf("p%d->%s", this.Param, target)
		}
		b.WriteString("\n")
	} else if c.conv == "member" {
		// The callee is a member of the same class, called on this: ecx stays as the caller received it.
		fmt.Fprintf(&b, "struct S\n{\n    %s%s(%s);\n    %s fn_%08x(%s);\n};\n\n", callee, target, strings.Join(types, ", "), c.ret,
			address, strings.Join(params, ", "))
	} else {
		if c.Call.CalleePops {
			callee += "__stdcall " // a plain callee that pops its own arguments; a thiscall member does so anyway
		}
		fmt.Fprintf(&b, "extern %s%s(%s);\n\n", callee, target, strings.Join(types, ", "))
	}
	head := c.ret
	name := fmt.Sprintf("fn_%08x", address)
	switch c.conv {
	case "":
	case "member":
		name = "S::" + name // the struct was written with the callee's declaration
	default:
		head += " " + c.conv
	}
	fmt.Fprintf(&b, "%s %s(%s)\n{\n", head, name, strings.Join(params, ", "))
	callText := fmt.Sprintf("%s(%s);", target, strings.Join(args, ", "))
	switch {
	case c.passThrough:
		fmt.Fprintf(&b, "    return %s\n", callText)
	case c.Call.ReturnsConst:
		value := fmt.Sprintf("%d", c.Call.ReturnValue)
		if c.ret == "bool" {
			value = map[bool]string{true: "true", false: "false"}[c.Call.ReturnValue != 0]
		}
		fmt.Fprintf(&b, "    %s\n    return %s;\n", callText, value)
	default:
		fmt.Fprintf(&b, "    %s\n", callText)
	}
	b.WriteString("}\n")
	return b.String()
}
