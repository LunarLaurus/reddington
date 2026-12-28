// Package asmsrc writes a function's machine code back as a MASM386 source, and says which functions look as if they were
// written in assembly to begin with.
//
// The source is a claim like any other: only the gate, which assembles it and compares the bytes, accepts it. Where an
// instruction has two encodings and the assembler chooses the other one, the gate says so.
package asmsrc

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// line is one decoded instruction and where it is.
type line struct {
	at   uint32
	inst x86asm.Inst
	raw  []byte
	to   uint32 // for an entry of a jump table, where it points; such a line holds no instruction
}

// decode reads code, which starts at address, to its end. The tables a jump reads its destinations from are taken as
// entries, not instructions. Trailing filler that follows the last way out is left off.
func decode(address uint32, code []byte) ([]line, error) {
	return decodeBits(address, code, 32)
}

// decodeBits is decode for code of bits 16 or 32. A 16-bit jump table holds two-byte entries that this does not tell from
// instructions, so 16-bit code that holds one fails to decode and says nothing about who wrote it.
func decodeBits(address uint32, code []byte, bits int) ([]line, error) {
	var out []line
	tables := map[uint32]bool{}
	end := address + uint32(len(code)) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	for at := 0; at < len(code); {
		here := address + uint32(at)
		if tables[here] {
			// The entries run until one points elsewhere, or the code one of them points to begins.
			stop := end
			for at+4 <= len(code) && address+uint32(at) < stop {
				to := binary.LittleEndian.Uint32(code[at:])
				if to < address || to >= end {
					break
				}
				if to > here && to < stop {
					stop = to
				}
				out = append(out, line{at: address + uint32(at), raw: code[at : at+4], to: to})
				at += 4
			}
			delete(tables, here)
			continue
		}
		inst, err := x86asm.Decode(code[at:], bits)
		if err != nil {
			return nil, fmt.Errorf("no instruction at 0x%08x", here)
		}
		if m, ok := inst.Args[0].(x86asm.Mem); ok && bits == 32 && inst.Op == x86asm.JMP && m.Index != 0 && m.Scale == 4 {
			if t := uint32(m.Disp); t > here && t < end { //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
				tables[t] = true
			}
		}
		out = append(out, line{at: here, inst: inst, raw: code[at : at+inst.Len]})
		at += inst.Len
	}
	for len(out) > 0 && out[len(out)-1].to == 0 && (out[len(out)-1].inst.Op == x86asm.INT || out[len(out)-1].raw[0] == 0x90) {
		out = out[:len(out)-1]
	}
	return out, nil
}

// Outside is the error of a short jump that leaves the code given: the source can say it only if the module also holds
// the code it lands in.
type Outside struct{ To uint32 }

func (e *Outside) Error() string { return "a short jump out of the function" }

// Source returns the assembly source of the code at address. isAddress says whether a 32-bit constant is an address in
// the program, which the source then names so that the assembler leaves a fixup there. more are the addresses at which
// further functions of the same module start inside code; each becomes a public procedure of its own.
func Source(address uint32, code []byte, isAddress func(uint32) bool, more ...uint32) (string, error) {
	lines, err := decode(address, code)
	if err != nil {
		return "", err
	}
	w := &writer{lo: address, hi: address + uint32(len(code)), isAddress: isAddress, starts: map[uint32]bool{}, //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
		labels: map[uint32]bool{}, procs: map[uint32]bool{}, data: map[uint32]bool{},
		funcs: map[uint32]bool{}, tables: map[uint32]bool{}}
	for _, l := range lines {
		w.starts[l.at] = true
		if l.to != 0 {
			w.tables[l.at] = true
		}
	}
	w.funcs[address] = true
	for _, a := range more {
		if !w.starts[a] {
			return "", fmt.Errorf("no instruction starts at the function 0x%08x", a)
		}
		w.funcs[a] = true
	}
	text := make([]string, len(lines))
	for i, l := range lines {
		if text[i], err = w.instruction(l); err != nil {
			return "", fmt.Errorf("0x%08x: %w", l.at, err)
		}
	}
	for i := 1; i < len(lines); i++ {
		// The assembler puts a wait before these itself, so a wait in the code belongs to the instruction after it.
		if with := waited[lines[i].inst.Op]; with != "" && lines[i-1].inst.Op == x86asm.FWAIT && !w.labels[lines[i].at] &&
			!w.funcs[lines[i].at] {
			_, operands, _ := strings.Cut(text[i], "\t")
			text[i-1], text[i] = "", with
			if operands != "" {
				text[i] += "\t" + operands
			}
		}
	}
	for i, l := range lines {
		if l.inst.Op == x86asm.FLDCW && l.to == 0 && (i == 0 || lines[i-1].inst.Op != x86asm.FWAIT) {
			return "", fmt.Errorf("0x%08x: fldcw without a wait, which this assembler cannot write", l.at)
		}
	}
	name := fmt.Sprintf("_fn_%08x", address)
	var b strings.Builder
	b.WriteString("\t.386p\n")
	if len(w.data) > 0 {
		b.WriteString("_DATA\tsegment dword use32 public 'DATA'\n")
		for _, a := range sorted(w.data) {
			fmt.Fprintf(&b, "\textrn\t_g_%08x:dword\n", a)
		}
		b.WriteString("_DATA\tends\n")
	}
	b.WriteString("_TEXT\tsegment dword use32 public 'CODE'\n\tassume\tcs:_TEXT, ds:_DATA, es:_DATA, ss:_DATA, fs:nothing, gs:nothing\n")
	if len(w.data) == 0 {
		b.Reset()
		b.WriteString("\t.386p\n_TEXT\tsegment dword use32 public 'CODE'\n\tassume\tcs:_TEXT, fs:nothing, gs:nothing\n")
	}
	for _, a := range sorted(w.procs) {
		fmt.Fprintf(&b, "\textrn\t_fn_%08x:near\n", a)
	}
	fmt.Fprintf(&b, "\tpublic\t%s\n%s\tproc\tnear\n", name, name)
	for i, l := range lines {
		if i > 0 && w.funcs[l.at] {
			next := fmt.Sprintf("_fn_%08x", l.at)
			fmt.Fprintf(&b, "%s\tendp\n\tpublic\t%s\n%s\tproc\tnear\n", name, next, next)
			name = next
		}
		if w.labels[l.at] {
			fmt.Fprintf(&b, "L_%08x:\n", l.at)
		}
		if text[i] != "" {
			fmt.Fprintf(&b, "\t%s\n", text[i])
		}
	}
	fmt.Fprintf(&b, "%s\tendp\n_TEXT\tends\n\tend\n", name)
	return b.String(), nil
}

func sorted(m map[uint32]bool) []uint32 {
	out := make([]uint32, 0, len(m))
	for a := range m {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

type writer struct {
	lo, hi    uint32
	isAddress func(uint32) bool
	starts    map[uint32]bool
	labels    map[uint32]bool
	procs     map[uint32]bool
	data      map[uint32]bool
	funcs     map[uint32]bool // where the module's own functions start
	tables    map[uint32]bool // where the entries of the jump tables are
}

var stringOps = map[x86asm.Op]bool{x86asm.MOVSB: true, x86asm.MOVSW: true, x86asm.MOVSD: true, x86asm.STOSB: true,
	x86asm.STOSW: true, x86asm.STOSD: true, x86asm.LODSB: true, x86asm.LODSW: true, x86asm.LODSD: true, x86asm.SCASB: true,
	x86asm.SCASW: true, x86asm.SCASD: true, x86asm.CMPSB: true, x86asm.CMPSW: true, x86asm.CMPSD: true}

// waited maps a floating point control instruction to the mnemonic the assembler writes with a wait in front of it.
var waited = map[x86asm.Op]string{x86asm.FLDCW: "fldcw", x86asm.FLDENV: "fldenv", x86asm.FNSTCW: "fstcw",
	x86asm.FNSTENV: "fstenv", x86asm.FNSTSW: "fstsw", x86asm.FNINIT: "finit", x86asm.FNCLEX: "fclex", x86asm.FNSAVE: "fsave",
	x86asm.FRSTOR: "frstor"}

// spelled holds the mnemonics the assembler knows by another name.
var spelled = map[x86asm.Op]string{x86asm.PUSHFD: "pushfd", x86asm.POPFD: "popfd", x86asm.XLATB: "xlatb"}

func (w *writer) instruction(l line) (string, error) {
	if l.to != 0 {
		if !w.starts[l.to] {
			return "", fmt.Errorf("a table entry that points into the middle of an instruction")
		}
		w.labels[l.to] = true
		return fmt.Sprintf("dd\toffset L_%08x", l.to), nil
	}
	in := l.inst
	op := spelled[in.Op]
	if op == "" {
		op = strings.ToLower(in.Op.String())
	}
	prefix := ""
	for _, p := range in.Prefix {
		switch {
		case p == 0:
		case p&0xff == 0xF3:
			prefix = "rep "
			if in.Op == x86asm.SCASB || in.Op == x86asm.SCASW || in.Op == x86asm.SCASD || in.Op == x86asm.CMPSB ||
				in.Op == x86asm.CMPSW || in.Op == x86asm.CMPSD {
				prefix = "repe "
			}
		case p&0xff == 0xF2:
			prefix = "repne "
		case p&0xff == 0xF0:
			prefix = "lock "
		}
	}
	if stringOps[in.Op] {
		return prefix + op, nil
	}
	var args []string
	for _, a := range in.Args {
		if a == nil {
			break
		}
		s, err := w.operand(l, a)
		if err != nil {
			return "", err
		}
		args = append(args, s)
	}
	// xchg of two registers reads the same either way round and has an encoding for each; the assembler takes the register
	// field from the first operand.
	if in.Op == x86asm.XCHG && len(args) == 2 && registerPair(l.raw, 0x86, 0x87) {
		args[0], args[1] = args[1], args[0]
	}
	if len(args) == 0 {
		return prefix + op, nil
	}
	return prefix + op + "\t" + strings.Join(args, ", "), nil
}

// registerPair says whether raw, past an operand size prefix, is one of the opcodes with two registers.
func registerPair(raw []byte, opcodes ...byte) bool {
	for len(raw) > 0 && raw[0] == 0x66 {
		raw = raw[1:]
	}
	if len(raw) < 2 || raw[1] < 0xC0 {
		return false
	}
	for _, op := range opcodes {
		if raw[0] == op {
			return true
		}
	}
	return false
}

var widths = map[int]string{1: "byte", 2: "word", 4: "dword", 8: "qword", 10: "tbyte"}

func (w *writer) operand(l line, a x86asm.Arg) (string, error) {
	switch v := a.(type) {
	case x86asm.Reg:
		return register(v)
	case x86asm.Imm:
		if l.inst.DataSize == 32 && w.isAddress(uint32(v)) && l.inst.Len >= 5 { //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
			if uint32(v) >= w.lo && uint32(v) < w.hi { //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
				return "", fmt.Errorf("a constant that points into the function itself")
			}
			w.data[uint32(v)] = true                             //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
			return fmt.Sprintf("offset _g_%08x", uint32(v)), nil //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
		}
		n := int64(v)
		if n < 0 {
			return "-" + hex(uint32(-n)), nil //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
		}
		return hex(uint32(n)), nil //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	case x86asm.Rel:
		to := l.at + uint32(l.inst.Len) + uint32(int32(v)) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
		short := ""
		if op := l.raw[0]; op == 0xEB || op&0xF0 == 0x70 {
			short = "short "
		}
		if to >= w.lo && to < w.hi && l.inst.Op != x86asm.CALL {
			if !w.starts[to] {
				return "", fmt.Errorf("a jump into the middle of an instruction")
			}
			w.labels[to] = true
			return fmt.Sprintf("%sL_%08x", short, to), nil
		}
		if short != "" || l.raw[0]&0xFC == 0xE0 {
			return "", &Outside{to}
		}
		if !w.funcs[to] {
			w.procs[to] = true
		}
		return fmt.Sprintf("_fn_%08x", to), nil
	case x86asm.Mem:
		return w.memory(l, v)
	}
	return "", fmt.Errorf("an operand of a kind the source cannot say")
}

func (w *writer) memory(l line, m x86asm.Mem) (string, error) {
	var parts []string
	if m.Base == 0 && m.Index == 0 && address16(l) {
		return "", fmt.Errorf("a 16-bit absolute address, which this assembler cannot write")
	}
	for i, r := range []x86asm.Reg{m.Base, m.Index} {
		if r == 0 {
			continue
		}
		s, err := register(r)
		if err != nil {
			return "", err
		}
		if i == 1 && m.Scale > 1 {
			s += fmt.Sprintf("*%d", m.Scale)
		}
		parts = append(parts, s)
	}
	inner := strings.Join(parts, "+")
	disp := uint32(m.Disp) //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
	symbol := ""
	switch {
	case w.tables[disp]:
		w.labels[disp] = true
		symbol = fmt.Sprintf("L_%08x", disp)
	case w.isAddress(disp):
		if disp >= w.lo && disp < w.hi {
			return "", fmt.Errorf("a table inside the function")
		}
		w.data[disp] = true
		symbol = fmt.Sprintf("_g_%08x", disp)
	case inner == "":
		inner = hex(disp)
	case int32(disp) < 0: //nolint:gosec // G115: 32-bit x86 addresses and displacements wrap by design
		inner += "-" + hex(-disp)
	case disp > 0:
		inner += "+" + hex(disp)
	}
	s := symbol
	if inner != "" {
		s += "[" + inner + "]"
	}
	if seg := m.Segment; seg != 0 && (seg == x86asm.FS || seg == x86asm.GS || overridden(l)) {
		name, err := register(seg)
		if err != nil {
			return "", err
		}
		s = name + ":" + s
	}
	size := l.inst.MemBytes
	if size == 0 {
		size = extendedSize(l.raw)
	}
	if width := widths[size]; width != "" && l.inst.Op != x86asm.LEA {
		s = width + " ptr " + s
	}
	return s, nil
}

// extendedSize is the size of the operands of the floating point instructions the decoder gives none for: the 80-bit
// loads and stores and the packed decimal and 64-bit integer ones.
func extendedSize(raw []byte) int {
	if len(raw) < 2 || raw[1] >= 0xC0 {
		return 0
	}
	switch reg := raw[1] >> 3 & 7; {
	case raw[0] == 0xDB && (reg == 5 || reg == 7), raw[0] == 0xDF && (reg == 4 || reg == 6):
		return 10
	case raw[0] == 0xDF && (reg == 5 || reg == 7):
		return 8
	}
	return 0
}

func address16(l line) bool {
	for _, p := range l.inst.Prefix {
		if p&0xff == 0x67 {
			return true
		}
	}
	return false
}

func overridden(l line) bool {
	for _, p := range l.inst.Prefix {
		switch p & 0xff {
		case 0x26, 0x2E, 0x36, 0x3E:
			return true
		}
	}
	return false
}

func register(r x86asm.Reg) (string, error) {
	switch {
	case r >= x86asm.F0 && r <= x86asm.F7:
		return fmt.Sprintf("st(%d)", int(r-x86asm.F0)), nil
	case r >= x86asm.AL && r <= x86asm.BH, r >= x86asm.AX && r <= x86asm.DI, r >= x86asm.EAX && r <= x86asm.EDI,
		r >= x86asm.ES && r <= x86asm.GS:
		return strings.ToLower(r.String()), nil
	}
	return "", fmt.Errorf("the register %s", r)
}

// hex writes n as the assembler reads it: decimal when that is the same, else hexadecimal with a leading digit.
func hex(n uint32) string {
	if n < 10 {
		return fmt.Sprint(n)
	}
	s := fmt.Sprintf("%xh", n)
	if s[0] > '9' {
		s = "0" + s
	}
	return s
}
