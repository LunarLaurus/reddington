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
			if dst, isMem := inst.Args[0].(x86asm.Mem); isMem && dst == field {
				if imm, isImm := inst.Args[1].(x86asm.Imm); isImm {
					f.Kind, f.Value = KindStore, int64(imm)
				} else {
					f.Kind = KindSet
				}
			} else {
				f.Kind = KindGet
				switch inst.Op {
				case x86asm.MOVSX:
					f.Sign = "signed"
				case x86asm.MOVZX:
					f.Sign = "unsigned"
				}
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
	typ         string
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

// Candidates lists every form for f, each under every switch set in flagSets; the switch set is the inner order, so the
// likeliest forms are tried under every set first.
func Candidates(f Facts, flagSets []string) []Candidate {
	types := []string{"int"}
	if f.Kind != KindConst {
		types = typesFor(f.Width, f.Sign)
	}
	var out []Candidate
	for _, member := range []bool{true, false} {
		for _, typ := range types {
			form := "free " + typ
			if member {
				form = "member " + typ
			}
			for _, flags := range flagSets {
				out = append(out, Candidate{Facts: f, Form: form, Flags: flags, member: member, typ: typ})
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
	var ret, params, body string
	switch c.Facts.Kind {
	case KindGet:
		ret, body = c.typ, "return "+c.access(field)+";"
	case KindSet:
		ret, params, body = "void", c.typ+" value", c.access(field)+" = value;"
	case KindStore:
		ret, body = "void", fmt.Sprintf("%s = %d;", c.access(field), c.Facts.Value)
	case KindConst:
		ret, body = "int", fmt.Sprintf("return %d;", c.Facts.Value)
	}
	if c.member {
		fmt.Fprintf(&b, "struct S\n{\n%s    %s %s(%s);\n};\n\n%s S::%s(%s)\n{\n    %s\n}\n", fields, ret, name, params, ret,
			name, params, body)
		return b.String()
	}
	free := "S* p"
	if params != "" {
		free += ", " + params
	}
	if c.Facts.Kind == KindConst {
		fmt.Fprintf(&b, "%s %s()\n{\n    %s\n}\n", ret, name, body)
		return b.String()
	}
	fmt.Fprintf(&b, "struct S\n{\n%s};\n\n%s %s(%s)\n{\n    %s\n}\n", fields, ret, name, free, body)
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
