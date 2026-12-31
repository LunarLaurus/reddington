// Package asm16 writes a MASM source for a function of a 16-bit Windows program that was written by hand: the
// instructions, with the places it jumps to as labels and what it refers to as external names. Such a function has no
// C to be found, so its source is read off the program, and the gate judges it like any other.
package asm16

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/ne"
)

// Function is the code to write out.
type Function struct {
	Name            string
	Segment, Offset int
	Code            []byte
}

// Program is what is known of the program around it.
type Program struct {
	// DGroup is the number of the automatic data segment and Data names its publics by offset.
	DGroup int
	Data   map[int]string
	// Code names the publics of each code segment by offset.
	Code map[int]map[int]string
	// Relocs are the loader's fixups of the function's segment, by site.
	Relocs map[uint16]ne.Reloc
	// Imports names what the loader takes from other modules, by "MODULE.ordinal".
	Imports map[string]string
}

type line struct {
	at   int
	text string
}

type writer struct {
	f       Function
	p       Program
	externs map[string]string // name to its type
	targets map[int]bool
	written map[int]bool // the instructions read so far
}

// Source returns the assembler source of f and how many of f.Code's bytes it covers: what follows the last return is
// left out when it is filler or not code.
func Source(f Function, p Program) (string, int, error) {
	w := &writer{f: f, p: p, externs: map[string]string{}, targets: map[int]bool{}, written: map[int]bool{}}
	var lines []line
	ret := ""
	end := 0
	for pc := 0; pc < len(f.Code); {
		b := f.Code[pc:]
		if ret != "" && padding(b) { // the linker's filler after the last return
			break
		}
		// a far call the linker made near
		if len(b) >= 5 && b[0] == 0x90 && b[1] == 0x0e && b[2] == 0xe8 {
			to := (f.Offset + pc + 5 + int(int16(uint16(b[3])|uint16(b[4])<<8))) & 0xffff //nolint:gosec // G115: 16 bits
			lines = append(lines, line{pc, "call " + w.code(f.Segment, to, "FAR")})
			pc += 5
			end = pc
			continue
		}
		in, err := x86asm.Decode(b, 16)
		if (err != nil || in.Len == 0) && ret != "" && !w.reached(pc) {
			break // what follows the last return is not code
		}
		if err != nil || in.Len == 0 {
			return "", 0, fmt.Errorf("%s: no instruction at %04x", f.Name, f.Offset+pc)
		}
		w.written[pc] = true
		text, err := w.instruction(in, pc)
		if err != nil {
			return "", 0, fmt.Errorf("%s at %04x: %w", f.Name, f.Offset+pc, err)
		}
		switch in.Op {
		case x86asm.RET:
			ret = "NEAR"
		case x86asm.LRET:
			ret = "FAR"
		}
		lines = append(lines, line{pc, text})
		pc += in.Len
		end = pc
	}
	if ret == "" {
		ret = "FAR"
	}
	var out strings.Builder
	out.WriteString(".286\n.MODEL MEDIUM\n")
	names := make([]string, 0, len(w.externs))
	for n := range w.externs {
		names = append(names, n)
	}
	sort.Strings(names)
	var code []string
	data := false
	for _, n := range names {
		if t := w.externs[n]; t == "WORD" {
			if !data {
				out.WriteString(".DATA\n")
				data = true
			}
			fmt.Fprintf(&out, "EXTRN %s:%s\n", n, t)
		} else {
			code = append(code, "EXTRN "+n+":"+t+"\n")
		}
	}
	out.WriteString(".CODE\n" + strings.Join(code, ""))
	fmt.Fprintf(&out, "PUBLIC _%s\n_%s PROC %s\n", f.Name, f.Name, ret)
	for _, l := range lines {
		if w.targets[l.at] {
			fmt.Fprintf(&out, "L%04x:\n", f.Offset+l.at)
			delete(w.targets, l.at)
		}
		out.WriteString("\t" + l.text + "\n")
	}
	if len(w.targets) > 0 {
		return "", 0, fmt.Errorf("%s: a jump into the middle of an instruction or out of the function", f.Name)
	}
	fmt.Fprintf(&out, "_%s ENDP\nEND\n", f.Name)
	return out.String(), end, nil
}

// reached says whether a jump seen so far lands at or after pc.
func (w *writer) reached(pc int) bool {
	for to := range w.targets {
		if to >= pc && !w.written[to] {
			return true
		}
	}
	return false
}

// padding says whether b is nothing but the bytes a linker fills with.
func padding(b []byte) bool {
	for _, c := range b {
		if c != 0x90 && c != 0 {
			return false
		}
	}
	return true
}

// constant names what the loader puts into an immediate.
func (w *writer) constant(r ne.Reloc) (string, error) {
	switch {
	case r.Source == ne.SourceSegment && r.Kind == ne.TargetInternal && int(r.Segment) == w.p.DGroup:
		return "DGROUP", nil
	case r.Source == ne.SourceOffset && r.Kind == ne.TargetOrdinal:
		if n := w.p.Imports[fmt.Sprintf("%s.%d", r.Module, r.Ordinal)]; n != "" {
			w.externs[n] = "ABS"
			return n, nil
		}
	}
	return "", fmt.Errorf("a fixup this cannot name")
}

// opcode is the first byte of an instruction's opcode, past its prefixes.
func opcode(in x86asm.Inst) byte {
	return byte(in.Opcode >> 24) //nolint:gosec // G115: the high byte
}

// code names a place in a code segment.
func (w *writer) code(segment, offset int, distance string) string {
	n := w.p.Code[segment][offset]
	if n == "" {
		n = fmt.Sprintf("_fn_%04x%04x", segment, offset)
	}
	w.externs[n] = distance
	return n
}

// data names a place in DGROUP.
func (w *writer) data(offset int) string {
	n := w.p.Data[offset]
	if n == "" {
		n = fmt.Sprintf("_g_%04x%04x", w.p.DGroup, offset)
	}
	w.externs[n] = "WORD"
	return n
}

func number(v int64) string {
	sign := ""
	if v < 0 {
		sign, v = "-", -v
	}
	if v < 10 {
		return fmt.Sprintf("%s%d", sign, v)
	}
	h := fmt.Sprintf("%Xh", v)
	if h[0] > '9' {
		h = "0" + h
	}
	return sign + h
}

func register(r x86asm.Reg) string {
	s := strings.ToLower(r.String())
	switch r {
	case x86asm.SPB:
		return "spl"
	case x86asm.BPB:
		return "bpl"
	}
	return s
}

var sizes = map[int]string{1: "byte ptr ", 2: "word ptr ", 4: "dword ptr "}

func (w *writer) memory(in x86asm.Inst, m x86asm.Mem) string {
	size := sizes[in.MemBytes]
	if in.Op == x86asm.LES || in.Op == x86asm.LDS {
		size = "dword ptr "
	}
	if in.Op == x86asm.LEA {
		size = ""
	}
	var parts []string
	for _, r := range []x86asm.Reg{m.Base, m.Index} {
		if r != 0 {
			parts = append(parts, register(r))
		}
	}
	disp := int64(int16(m.Disp)) //nolint:gosec // G115: a 16-bit displacement
	override := ""
	if m.Segment != 0 {
		override = register(m.Segment) + ":"
	}
	// An address in DGROUP is named: a displacement on its own, or one too large to be a member's offset.
	named := ""
	if (m.Segment == 0 && m.Base != x86asm.BP || m.Segment == x86asm.SS && m.Base != x86asm.BP) && (len(parts) == 0 || disp > 127 || disp < -128) {
		named = w.data(int(uint16(disp))) //nolint:gosec // G115: 16 bits
	}
	switch {
	case named != "" && len(parts) == 0:
		if size != "" && size != sizes[2] {
			return size + override + named
		}
		return override + named
	case named != "":
		return size + override + named + "[" + strings.Join(parts, "+") + "]"
	case len(parts) == 0:
		return size + override + "[" + number(int64(uint16(disp))) + "]" //nolint:gosec // G115: 16 bits
	}
	at := strings.Join(parts, "+")
	if disp > 0 {
		at += "+" + number(disp)
	} else if disp < 0 {
		at += number(disp)
	}
	return size + override + "[" + at + "]"
}

var strings16 = map[x86asm.Op]bool{x86asm.MOVSB: true, x86asm.MOVSW: true, x86asm.STOSB: true, x86asm.STOSW: true,
	x86asm.LODSB: true, x86asm.LODSW: true, x86asm.SCASB: true, x86asm.SCASW: true, x86asm.CMPSB: true, x86asm.CMPSW: true}

func (w *writer) instruction(in x86asm.Inst, pc int) (string, error) {
	op := strings.ToLower(in.Op.String())
	if strings16[in.Op] {
		for _, p := range in.Prefix {
			switch p & 0xff {
			case x86asm.PrefixREP:
				if in.Op == x86asm.CMPSB || in.Op == x86asm.CMPSW || in.Op == x86asm.SCASB || in.Op == x86asm.SCASW {
					return "repe " + op, nil
				}
				return "rep " + op, nil
			case x86asm.PrefixREPN:
				return "repne " + op, nil
			case x86asm.PrefixES, x86asm.PrefixCS, x86asm.PrefixSS:
				return "", fmt.Errorf("a string instruction with a segment override")
			}
		}
		return op, nil
	}
	switch in.Op {
	case x86asm.LRET, x86asm.RET:
		if n, ok := in.Args[0].(x86asm.Imm); ok {
			return "ret " + number(int64(n)), nil
		}
		return "ret", nil
	case x86asm.XLATB:
		for _, p := range in.Prefix {
			switch p & 0xff {
			case x86asm.PrefixES:
				return "xlat byte ptr es:[bx]", nil
			case x86asm.PrefixCS:
				return "xlat byte ptr cs:[bx]", nil
			case x86asm.PrefixSS:
				return "xlat byte ptr ss:[bx]", nil
			}
		}
		return "xlatb", nil
	case x86asm.PUSHA:
		return "pusha", nil
	case x86asm.POPA:
		return "popa", nil
	case x86asm.CWD:
		return "cwd", nil
	case x86asm.CBW:
		return "cbw", nil
	case x86asm.PUSHF:
		return "pushf", nil
	case x86asm.POPF:
		return "popf", nil
	}
	site := w.f.Offset + pc + 1
	if in.Op == x86asm.LCALL {
		r, ok := w.p.Relocs[uint16(site)] //nolint:gosec // G115: inside a 64 KiB segment
		if far, o := in.Args[1].(x86asm.Imm); !ok && o {
			if s, has := w.p.Relocs[uint16(site+2)]; has && s.Source == ne.SourceSegment && s.Kind == ne.TargetInternal { //nolint:gosec // G115: as above
				return "call " + w.code(int(s.Segment), int(uint16(far)), "FAR"), nil //nolint:gosec // G115: 16 bits
			}
		}
		switch {
		case !ok:
			return "", fmt.Errorf("a far call the loader does not fix up")
		case r.Kind == ne.TargetInternal:
			return "call " + w.code(int(r.Segment), int(r.Offset), "FAR"), nil
		}
		n := w.p.Imports[fmt.Sprintf("%s.%d", r.Module, r.Ordinal)]
		if n == "" {
			return "", fmt.Errorf("an import the libraries do not name: %s.%d", r.Module, r.Ordinal)
		}
		w.externs[n] = "FAR"
		return "call " + n, nil
	}
	if rel, ok := in.Args[0].(x86asm.Rel); ok {
		to := pc + in.Len + int(rel)
		if in.Op == x86asm.CALL {
			return "call " + w.code(w.f.Segment, (w.f.Offset+to)&0xffff, "NEAR"), nil
		}
		w.targets[to] = true
		label := fmt.Sprintf("L%04x", w.f.Offset+to)
		switch {
		case in.Op != x86asm.JMP:
			if op == "jne" {
				op = "jnz"
			}
			return op + " " + label, nil
		case in.Len == 2:
			return "jmp short " + label, nil
		}
		return "jmp near ptr " + label, nil
	}
	fixed := ""
	for i := range in.Len {
		r, ok := w.p.Relocs[uint16(w.f.Offset+pc+i)] //nolint:gosec // G115: inside a 64 KiB segment
		if !ok {
			continue
		}
		name, err := w.constant(r)
		if err != nil || i != in.Len-2 {
			return "", fmt.Errorf("a fixup this cannot write")
		}
		fixed = name
	}
	var args []string
	for _, a := range in.Args {
		switch v := a.(type) {
		case nil:
		case x86asm.Reg:
			args = append(args, register(v))
		case x86asm.Imm:
			if fixed != "" {
				args = append(args, fixed)
				fixed = ""
				continue
			}
			n := int64(v)
			if in.MemBytes == 2 || in.DataSize == 16 {
				n = int64(int16(n)) //nolint:gosec // G115: 16 bits
				if n < -128 {
					n = int64(uint16(n)) //nolint:gosec // G115: 16 bits
				}
			}
			args = append(args, number(n))
		case x86asm.Mem:
			args = append(args, w.memory(in, v))
		default:
			return "", fmt.Errorf("an operand this cannot write: %v", a)
		}
	}
	if fixed != "" {
		return "", fmt.Errorf("a fixup of an address this cannot write")
	}
	// MASM shortens a small immediate on its own; where the program has the long form the source says it is a word.
	if n := len(args); n == 2 && opcode(in) == 0x81 {
		if v, ok := in.Args[1].(x86asm.Imm); ok && int16(v) >= -128 && int16(v) <= 127 { //nolint:gosec // G115: 16 bits
			args[1] = "word ptr " + args[1]
		}
	}
	// MASM puts the first register of an exchange or a test in the reg field, as this program's bytes have it.
	if (in.Op == x86asm.XCHG || in.Op == x86asm.TEST) && len(args) == 2 {
		if _, a := in.Args[0].(x86asm.Reg); a {
			if _, b := in.Args[1].(x86asm.Reg); b {
				args[0], args[1] = args[1], args[0]
			}
		}
	}
	if len(args) == 0 {
		return op, nil
	}
	return op + " " + strings.Join(args, ","), nil
}
