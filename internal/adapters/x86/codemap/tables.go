package codemap

import (
	"sort"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/pe"
)

// This file reads the two tables through which Microsoft's C++ compiler and run-time library reach code that no call
// leads to: the exception tables, which hold the catch blocks, and the start-up tables, which hold the static
// initialisers. Both are read by their shape, so a program without them gives nothing.

const (
	// The FuncInfo magic numbers of the three layouts of an exception table.
	funcInfoFirst, funcInfoLast = 0x19930520, 0x19930522
	// maxTries and maxCatches bound what one table may claim; a larger claim is data that happens to hold the magic.
	maxTries, maxCatches = 1024, 256
	// maxStartTable is the most bytes a start-up table is read for.
	maxStartTable = 1 << 16
)

// word reads the 4-byte value at va, false when the program's file does not hold it.
func word(img *pe.Image, va uint32) (uint32, bool) {
	b, err := img.ReadAt(va, 4)
	if err != nil {
		return 0, false
	}
	return le32(b), true
}

// catchBlocks lists the addresses in [lo, hi) that an exception table names as the handler of a catch, in order.
func catchBlocks(img *pe.Image, lo, hi uint32) []uint32 {
	const code, execute = 0x20, 0x20000000
	found := map[uint32]bool{}
	for _, s := range img.Sections {
		if s.Characteristics&(code|execute) != 0 {
			continue
		}
		size := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < size {
			size = s.VirtualSize
		}
		b, err := img.ReadAt(s.VA, int(size))
		if err != nil {
			continue
		}
		for i := 0; i+20 <= len(b); i += 4 {
			if magic := le32(b[i:]); magic < funcInfoFirst || magic > funcInfoLast {
				continue
			}
			for _, h := range handlers(img, le32(b[i+12:]), le32(b[i+16:])) {
				if h >= lo && h < hi {
					found[h] = true
				}
			}
		}
	}
	return sorted(found)
}

// handlers lists the catch handlers of the try blocks at blocks. A table that does not read as one gives none.
func handlers(img *pe.Image, tries, blocks uint32) []uint32 {
	if tries == 0 || tries > maxTries {
		return nil
	}
	var out []uint32
	for t := uint32(0); t < tries; t++ {
		// tryLow, tryHigh, catchHigh, nCatches, pHandlerArray
		catches, ok1 := word(img, blocks+20*t+12)
		array, ok2 := word(img, blocks+20*t+16)
		if !ok1 || !ok2 || catches == 0 || catches > maxCatches {
			return nil
		}
		for c := uint32(0); c < catches; c++ {
			// adjectives, pType, dispCatchObj, addressOfHandler
			h, ok := word(img, array+16*c+12)
			if !ok {
				return nil
			}
			out = append(out, h)
		}
	}
	return out
}

// initialisers lists the functions that the start-up tables of the functions found so far hold. A table is what a call
// takes as `push last; push first; call`, between two empty slots, each other slot empty or pointing into the code.
func (mp *mapper) initialisers(img *pe.Image, funcs []Function) []uint32 {
	found := map[uint32]bool{}
	for _, f := range funcs {
		_, insns := mp.follow(f.Start, f.End)
		for i := 0; i+2 < len(insns); i++ {
			last, ok1 := pushed(insns[i])
			first, ok2 := pushed(insns[i+1])
			if !ok1 || !ok2 || insns[i+2].inst.Op != x86asm.CALL || !adjacent(insns[i], insns[i+1]) ||
				!adjacent(insns[i+1], insns[i+2]) {
				continue
			}
			for _, a := range mp.startTable(img, first, last) {
				found[a] = true
			}
		}
	}
	return sorted(found)
}

// startTable reads the table from its first slot to its last, or nothing when the two do not bound one.
func (mp *mapper) startTable(img *pe.Image, first, last uint32) []uint32 {
	if last <= first || (last-first)%4 != 0 || last-first > maxStartTable || (first >= mp.lo && first < mp.hi) {
		return nil
	}
	var out []uint32
	for at := first; at <= last; at += 4 {
		v, ok := word(img, at)
		switch {
		case !ok || (v != 0 && (at == first || at == last)):
			return nil
		case v == 0:
		case v < mp.lo || v >= mp.hi:
			return nil
		default:
			out = append(out, v)
		}
	}
	return out
}

// stubTargets are the functions that a start-up stub jumps on to: the compiler writes a static initialiser as a few calls
// and jumps to the body that follows it.
func (mp *mapper) stubTargets(a uint32) []uint32 {
	_, insns := mp.follow(a, mp.hi)
	var out []uint32
	for _, in := range insns {
		if in.pc < a || (len(out) > 0 && in.pc >= out[0]) {
			break
		}
		switch in.inst.Op {
		case x86asm.CALL:
		case x86asm.JMP:
			if t, ok := branchTarget(in.pc, in.inst); ok && t > in.pc && t < mp.hi {
				out = append(out, t)
			}
		default:
			return out
		}
	}
	return out
}

func pushed(l located) (uint32, bool) {
	if l.inst.Op != x86asm.PUSH {
		return 0, false
	}
	v, ok := l.inst.Args[0].(x86asm.Imm)
	return uint32(v), ok //nolint:gosec // G115: a 32-bit immediate
}

func adjacent(a, b located) bool {
	return a.pc+uint32(a.inst.Len) == b.pc //nolint:gosec // G115: an instruction is at most 15 bytes
}

func sorted(set map[uint32]bool) []uint32 {
	out := make([]uint32, 0, len(set))
	for a := range set {
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}
