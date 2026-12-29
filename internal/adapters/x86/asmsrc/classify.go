package asmsrc

import (
	"fmt"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Habits is what the compiler was seen to write, learned from functions already matched from C or C++.
type Habits struct{ seen map[byte]bool }

// NewHabits returns habits with nothing learned.
func NewHabits() *Habits { return &Habits{seen: map[byte]bool{}} }

// Learn records the encodings of a function the compiler is known to have written.
func (h *Habits) Learn(address uint32, code []byte) {
	lines, err := decode(address, code)
	if err != nil {
		return
	}
	for _, l := range lines {
		if op, ok := twoWay(l); ok {
			h.seen[op] = true
		}
	}
}

// twoWay returns the opcode of a register to register instruction that has a second encoding with the operands the other
// way round (31 C0 and 33 C0 are both xor eax,eax). A compiler holds to one; an assembler holds to its own.
func twoWay(l line) (byte, bool) {
	raw := l.raw
	for len(raw) > 0 && (raw[0] == 0x66 || raw[0] == 0x67) {
		raw = raw[1:]
	}
	if len(raw) < 2 || raw[1] < 0xC0 {
		return 0, false
	}
	op := raw[0]
	if op >= 0x88 && op <= 0x8B || op < 0x40 && op&7 < 4 {
		return op, true
	}
	return 0, false
}

// handOnly are the instructions the compilers of this kind never write.
var handOnly = map[x86asm.Op]bool{x86asm.CLC: true, x86asm.STC: true, x86asm.CMC: true, x86asm.CLI: true, x86asm.STI: true,
	x86asm.PUSHFD: true, x86asm.POPFD: true, x86asm.PUSHAD: true, x86asm.POPAD: true, x86asm.JECXZ: true, x86asm.LOOP: true,
	x86asm.LOOPE: true, x86asm.LOOPNE: true, x86asm.BT: true, x86asm.BTC: true, x86asm.BTR: true, x86asm.BTS: true,
	x86asm.BSF: true, x86asm.BSR: true, x86asm.RCL: true, x86asm.RCR: true, x86asm.XLATB: true, x86asm.IN: true,
	x86asm.OUT: true, x86asm.STD: true}

var readsCarry = map[x86asm.Op]bool{x86asm.JB: true, x86asm.JAE: true, x86asm.JA: true, x86asm.JBE: true, x86asm.JE: true,
	x86asm.JNE: true, x86asm.JS: true, x86asm.JNS: true, x86asm.JL: true, x86asm.JGE: true, x86asm.JLE: true, x86asm.JG: true,
	x86asm.ADC: true, x86asm.SBB: true}

// Stub is the reason for a function that is one jump through a pointer at a fixed address: the stub an import library or a
// linker puts in a program. No C or C++ compiler of this kind writes a function that is only that.
const Stub = "a stub that jumps through a pointer"

func stub(lines []line) bool {
	if len(lines) != 1 || lines[0].inst.Op != x86asm.JMP {
		return false
	}
	m, ok := lines[0].inst.Args[0].(x86asm.Mem)
	return ok && m.Base == 0 && m.Index == 0
}

// genuineOps are the instructions that the gate takes alone as the sign of hand-written code, by the width of the code,
// kept to instructions that no C or C++ compiler of the era writes from source: some compiler writes rcl and rcr for long
// shifts, in and out for the port intrinsics, and bt and bsf for intrinsics. The set errs towards refusing assembly.
//
// The 32-bit set has not been measured against a compiler's output. The 16-bit std, loop, loope and loopne, and the signs
// of handShape, were measured against Microsoft C 7.0: none is in 685 compiled functions of a shipped program, nor in the
// listings of 28 sources (samples and probes written to draw them out) compiled with nine switch sets, other than from
// inline assembly. cld, lods, stos, movs and int are in that output, so they are no sign.
var genuineOps = map[int]map[x86asm.Op]bool{
	32: {x86asm.CLC: true, x86asm.STC: true, x86asm.CMC: true, x86asm.CLI: true, x86asm.STI: true, x86asm.PUSHFD: true,
		x86asm.POPFD: true, x86asm.PUSHAD: true, x86asm.POPAD: true, x86asm.JECXZ: true, x86asm.XLATB: true},
	// A 16-bit compiler writes pusha and popa for an interrupt function, pushf and popf for one that saves the flags, and
	// cli and sti for the _disable and _enable intrinsics, so those are left out.
	16: {x86asm.CLC: true, x86asm.STC: true, x86asm.CMC: true, x86asm.JCXZ: true, x86asm.XLATB: true, x86asm.STD: true,
		x86asm.LOOP: true, x86asm.LOOPE: true, x86asm.LOOPNE: true},
}

// handShape returns the reason lines[i] of 16-bit code is hand written by its form and not its mnemonic alone, or "": an
// exchange of two byte registers, a breakpoint, or a branch on the bit a shift moved out. See genuineOps for what was
// measured.
func handShape(lines []line, i int) string {
	raw := lines[i].raw
	switch {
	case len(raw) == 2 && raw[0] == 0x86 && raw[1] >= 0xC0:
		return "exchanges two byte registers"
	case len(raw) == 1 && raw[0] == 0xCC, len(raw) == 2 && raw[0] == 0xCD && raw[1] == 3:
		return "uses int 3"
	}
	if i > 0 {
		prev, op := lines[i-1].inst.Op, lines[i].inst.Op
		if (prev == x86asm.SHL || prev == x86asm.SHR) && (op == x86asm.JB || op == x86asm.JAE) {
			return "branches on the bit a shift moved out"
		}
	}
	return ""
}

// Genuine returns the reasons the gate may take the function at address as hand written, none when there are none. bits is
// 16 or 32. It uses nothing but the function's own bytes: a function of a width it has no signs for, or whose bytes do not
// all decode (data among the code, a 16-bit jump table), has no reasons. Unlike Classify it is not for finding candidates:
// a missed function costs a refusal, a wrong one lets assembly through.
func Genuine(address uint32, code []byte, bits int) []string {
	ops, ok := genuineOps[bits]
	if !ok {
		return nil
	}
	lines, err := decodeBits(address, code, bits)
	if err != nil {
		return nil
	}
	why := map[string]bool{}
	for i, l := range lines {
		if ops[l.inst.Op] {
			why["uses "+strings.ToLower(l.inst.Op.String())] = true
		}
		if prev := lines[max(i-1, 0)].inst.Op; i > 0 && (prev == x86asm.CALL || prev == x86asm.LCALL) && readsCarry[l.inst.Op] {
			why["reads flags a call returned"] = true
		}
		if bits == 16 {
			if shape := handShape(lines, i); shape != "" {
				why[shape] = true
			}
		}
	}
	out := make([]string, 0, len(why))
	for w := range why {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}

// Classify returns the reasons to think the function was written in assembly, none when there are none.
func (h *Habits) Classify(address uint32, code []byte) []string {
	lines, err := decode(address, code)
	if err != nil {
		return nil // data among the code says nothing about who wrote it
	}
	why := map[string]bool{}
	if stub(lines) {
		why[Stub] = true
	}
	for i, l := range lines {
		if handOnly[l.inst.Op] {
			why["uses "+strings.ToLower(l.inst.Op.String())] = true
		}
		if i > 0 && lines[i-1].inst.Op == x86asm.CALL && readsCarry[l.inst.Op] {
			why["reads flags a call returned"] = true
		}
		if op, ok := twoWay(l); ok && len(h.seen) > 0 && !h.seen[op] && h.seen[op^2] {
			why[fmt.Sprintf("encoding %02x where the compiler writes %02x", op, op^2)] = true
		}
	}
	out := make([]string, 0, len(why))
	for w := range why {
		out = append(out, w)
	}
	sort.Strings(out)
	return out
}
