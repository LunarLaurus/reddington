// Package seeds writes first candidates for the smallest functions of an x86 program from their instructions alone:
// a field getter, a field setter, a store of a constant into a field, or a function that returns a constant. Read takes
// the field's offset and width and the constant from the decoded bytes; Candidates lists, in a fixed order, the plain
// C++ forms such a function could have been written in (member or free function, each type of that width) under each
// switch set; the gate compiles them and decides. Nothing else is generated: a function with a call, a branch or more
// than one field is left to people and other generators.
package seeds

import (
	"fmt"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Kind is what a small function does.
type Kind string

// The kinds a seed can be written for.
const (
	KindGet   Kind = "get"
	KindSet   Kind = "set"
	KindStore Kind = "store"
	KindConst Kind = "const"
)

// Facts are what the instructions of one small function say about it.
type Facts struct {
	Kind Kind
	// Offset and Width are the field's offset in its object and its size in bytes (get, set, store).
	Offset uint32
	Width  int
	// Value is the constant stored or returned (store, const).
	Value int64
	// Sign is "signed" or "unsigned" when the instruction that read the field says so (movsx, movzx), else "".
	Sign string
	// FPU is "fild" when a getter loads an integer field onto the FPU stack (it returns a floating value), "fld" when it
	// loads a floating field, else "".
	FPU string
	// ArgBytes is N of a final ret N: the bytes of arguments the function pops itself.
	ArgBytes int
}

// Read decodes code, the whole function, and returns its facts. ok is false when the function is not one of the four
// kinds: it calls, branches, touches more than one field or does not end in ret.
func Read(code []byte) (Facts, bool) {
	var f Facts
	fields, consts, rets := 0, 0, 0
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return Facts{}, false
		}
		at += inst.Len
		switch inst.Op {
		case x86asm.RET:
			rets++
			if at != len(code) {
				return Facts{}, false
			}
			if n, isImm := inst.Args[0].(x86asm.Imm); isImm {
				f.ArgBytes = int(n)
			}
			continue
		case x86asm.CALL, x86asm.JMP, x86asm.LCALL, x86asm.LJMP:
			return Facts{}, false
		case x86asm.PUSH, x86asm.POP:
			if r, isReg := inst.Args[0].(x86asm.Reg); isReg && r == x86asm.EBP {
				continue
			}
			return Facts{}, false
		}
		if strings.HasPrefix(inst.Op.String(), "J") || strings.HasPrefix(inst.Op.String(), "LOOP") {
			return Facts{}, false
		}
		field, isField := fieldArg(inst)
		switch {
		case isField:
			fields++
			if fields > 1 {
				return Facts{}, false
			}
			f.Offset, f.Width = uint32(field.Disp), inst.MemBytes //nolint:gosec // G115: a field offset is small and positive
			if inst.MemBytes == 0 {
				f.Width = inst.DataSize / 8
			}
			dst, dstIsMem := inst.Args[0].(x86asm.Mem)
			switch {
			case inst.Op == x86asm.FILD || inst.Op == x86asm.FLD:
				f.Kind, f.FPU = KindGet, strings.ToLower(inst.Op.String())
			case inst.Op == x86asm.MOV && dstIsMem && dst == field:
				if imm, isImm := inst.Args[1].(x86asm.Imm); isImm {
					f.Kind, f.Value = KindStore, int64(imm)
				} else {
					f.Kind = KindSet
				}
			case inst.Op == x86asm.MOV && !dstIsMem:
				f.Kind = KindGet
			case inst.Op == x86asm.MOVSX:
				f.Kind, f.Sign = KindGet, "signed"
			case inst.Op == x86asm.MOVZX:
				f.Kind, f.Sign = KindGet, "unsigned"
			default:
				return Facts{}, false
			}
		case isConstantToEAX(inst):
			consts++
			f.Value = constantOf(inst)
		case isPlainMove(inst):
		default:
			return Facts{}, false
		}
	}
	switch {
	case rets != 1:
		return Facts{}, false
	case fields == 1 && consts == 0 && f.Offset < 0x1000:
		return f, true
	case fields == 0 && consts == 1:
		f.Kind = KindConst
		return f, true
	}
	return Facts{}, false
}

// fieldArg returns the memory operand of inst that addresses a field: a register base other than esp and ebp, no index.
func fieldArg(inst x86asm.Inst) (x86asm.Mem, bool) {
	for _, a := range inst.Args {
		m, isMem := a.(x86asm.Mem)
		if !isMem {
			continue
		}
		if m.Base != 0 && m.Base != x86asm.ESP && m.Base != x86asm.EBP && m.Index == 0 && m.Segment == 0 && m.Disp >= 0 {
			return m, true
		}
	}
	return x86asm.Mem{}, false
}

// isConstantToEAX says whether inst sets eax to a constant: mov eax,imm or xor eax,eax.
func isConstantToEAX(inst x86asm.Inst) bool {
	dst, isReg := inst.Args[0].(x86asm.Reg)
	if !isReg || dst != x86asm.EAX {
		return false
	}
	switch inst.Op {
	case x86asm.MOV:
		_, isImm := inst.Args[1].(x86asm.Imm)
		return isImm
	case x86asm.XOR:
		src, isReg := inst.Args[1].(x86asm.Reg)
		return isReg && src == x86asm.EAX
	}
	return false
}

func constantOf(inst x86asm.Inst) int64 {
	if imm, isImm := inst.Args[1].(x86asm.Imm); isImm {
		return int64(int32(imm)) //nolint:gosec // G115: a 32-bit immediate read as signed
	}
	return 0
}

// isPlainMove says whether inst only moves an argument or the frame: mov reg,reg or mov reg,[esp/ebp+N].
func isPlainMove(inst x86asm.Inst) bool {
	if inst.Op != x86asm.MOV {
		return false
	}
	if _, isReg := inst.Args[0].(x86asm.Reg); !isReg {
		return false
	}
	switch src := inst.Args[1].(type) {
	case x86asm.Reg:
		return true
	case x86asm.Mem:
		return (src.Base == x86asm.ESP || src.Base == x86asm.EBP) && src.Index == 0
	}
	return false
}

// Candidate is one source form under one switch set.
type Candidate struct {
	Facts Facts
	// Form names the way the function is written, for example "member int"; Flags is the switch set.
	Form, Flags string
	member      bool
	// typ is the field's type and ret the return type (they differ when an FPU load returns a floating value).
	typ, ret string
	// conv is "" or "__stdcall"; extra is how many unused int arguments make up the bytes ret N pops.
	conv  string
	extra int
}

// typesFor lists the C types of a field of width bytes, the reading instruction's sign first.
func typesFor(width int, sign string) []string {
	var signed, unsigned string
	switch width {
	case 1:
		signed, unsigned = "char", "unsigned char"
	case 2:
		signed, unsigned = "short", "unsigned short"
	case 4:
		signed, unsigned = "int", "unsigned int"
	default:
		return nil
	}
	switch sign {
	case "signed":
		return []string{signed}
	case "unsigned":
		return []string{unsigned}
	}
	return []string{signed, unsigned}
}

// typePair is a field type and the type the function returns.
type typePair struct{ field, ret string }

// pairsFor lists the field and return types for f: for an FPU load, the field type its width and instruction give,
// returned as each floating type; otherwise each type of the field's width, returned as itself.
func pairsFor(f Facts) []typePair {
	if f.Kind == KindConst {
		return []typePair{{"int", "int"}}
	}
	var fields []string
	switch {
	case f.FPU == "fild" && f.Width == 2:
		fields = []string{"short"}
	case f.FPU == "fild" && f.Width == 4:
		fields = []string{"int", "long"}
	case f.FPU == "fld" && f.Width == 4:
		fields = []string{"float"}
	case f.FPU == "fld" && f.Width == 8:
		fields = []string{"double"}
	case f.FPU == "fld" && f.Width == 10:
		fields = []string{"long double"}
	case f.FPU != "":
		return nil
	default:
		var out []typePair
		for _, t := range typesFor(f.Width, f.Sign) {
			out = append(out, typePair{t, t})
		}
		return out
	}
	var out []typePair
	for _, field := range fields {
		rets := []string{"double", "float", "long double"}
		if f.FPU == "fld" {
			rets = []string{field}
			if field != "double" {
				rets = append(rets, "double")
			}
		}
		for _, r := range rets {
			out = append(out, typePair{field, r})
		}
	}
	return out
}

// stackParams is how many 4-byte arguments the form declares on the stack before any extra ones: the object pointer of
// a free function and the value of a setter.
func stackParams(f Facts, member bool) int {
	n := 0
	if !member && f.Kind != KindConst {
		n++
	}
	if f.Kind == KindSet {
		n++
	}
	return n
}

// callForms lists the calling convention and the count of unused int arguments to try. With no ret N there is one: the
// default convention and none. With ret N, the default and __stdcall each with enough extra arguments to make up N, for
// the object pointer passed in a register (Visual C++) and on the stack (Borland).
func callForms(f Facts, member bool) [][2]int {
	if f.ArgBytes == 0 {
		return [][2]int{{0, 0}}
	}
	n := f.ArgBytes / 4
	explicit := stackParams(f, member)
	var out [][2]int
	for conv := 0; conv < 2; conv++ {
		for _, e := range []int{n - explicit, n - explicit - 1} {
			if e < 0 || (e == n-explicit-1 && !member) {
				continue
			}
			out = append(out, [2]int{conv, e})
		}
	}
	return out
}

// Candidates lists every form for f, each under every switch set in flagSets; the switch set is the inner order, so the
// likeliest forms are tried under every set first.
func Candidates(f Facts, flagSets []string) []Candidate {
	var out []Candidate
	for _, member := range []bool{true, false} {
		for _, tp := range pairsFor(f) {
			for _, cf := range callForms(f, member) {
				conv := ""
				if cf[0] == 1 {
					conv = "__stdcall"
				}
				form := "free "
				if member {
					form = "member "
				}
				form += tp.field
				if tp.ret != tp.field {
					form += " as " + tp.ret
				}
				if conv != "" {
					form += " " + conv
				}
				if cf[1] > 0 {
					form += fmt.Sprintf(" +%d", cf[1])
				}
				for _, flags := range flagSets {
					out = append(out, Candidate{Facts: f, Form: form, Flags: flags, member: member, typ: tp.field,
						ret: tp.ret, conv: conv, extra: cf[1]})
				}
			}
		}
	}
	return out
}

// Render writes the candidate as the source of the function at address of size bytes.
func (c Candidate) Render(address uint32, size int) string {
	name := fmt.Sprintf("fn_%08x", address)
	var b strings.Builder
	fmt.Fprintf(&b, "// 0x%08x MATCH flags=%s size=%d\n", address, c.Flags, size)
	fields := c.fields()
	field := fmt.Sprintf("f%x", c.Facts.Offset)
	var ret, body string
	var params []string
	if !c.member && c.Facts.Kind != KindConst {
		params = append(params, "S* p")
	}
	switch c.Facts.Kind {
	case KindGet:
		ret, body = c.ret, "return "+c.access(field)+";"
	case KindSet:
		ret, body = "void", c.access(field)+" = value;"
		params = append(params, c.typ+" value")
	case KindStore:
		ret, body = "void", fmt.Sprintf("%s = %d;", c.access(field), c.Facts.Value)
	case KindConst:
		ret, body = "int", fmt.Sprintf("return %d;", c.Facts.Value)
	}
	for i := 0; i < c.extra; i++ {
		params = append(params, "int")
	}
	sig := strings.Join(params, ", ")
	head := ret
	if c.conv != "" {
		head += " " + c.conv
	}
	if c.member {
		fmt.Fprintf(&b, "struct S\n{\n%s    %s %s(%s);\n};\n\n%s S::%s(%s)\n{\n    %s\n}\n", fields, head, name, sig, head,
			name, sig, body)
		return b.String()
	}
	if c.Facts.Kind == KindConst {
		fmt.Fprintf(&b, "%s %s(%s)\n{\n    %s\n}\n", head, name, sig, body)
		return b.String()
	}
	fmt.Fprintf(&b, "struct S\n{\n%s};\n\n%s %s(%s)\n{\n    %s\n}\n", fields, head, name, sig, body)
	return b.String()
}

func (c Candidate) access(field string) string {
	if c.member {
		return field
	}
	return "p->" + field
}

// fields declares the struct's members up to and including the field: whole ints on 4-byte boundaries, chars for the
// bytes between, each named by its offset. A constant needs none.
func (c Candidate) fields() string {
	if c.Facts.Kind == KindConst {
		return ""
	}
	var b strings.Builder
	off := c.Facts.Offset
	for pos := uint32(0); pos < off; {
		if pos%4 == 0 && off-pos >= 4 {
			fmt.Fprintf(&b, "    int f%x;\n", pos)
			pos += 4
			continue
		}
		fmt.Fprintf(&b, "    char f%x;\n", pos)
		pos++
	}
	fmt.Fprintf(&b, "    %s f%x;\n", c.typ, off)
	return b.String()
}
