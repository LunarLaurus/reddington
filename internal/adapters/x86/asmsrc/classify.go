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
