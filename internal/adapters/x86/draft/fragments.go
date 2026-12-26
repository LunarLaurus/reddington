package draft

import (
	"encoding/binary"

	"golang.org/x/arch/x86/x86asm"
)

// Fragments finds the addresses of a function table that are no functions but blocks of others. A tool that moved rarely used
// blocks away left each somewhere on its own, with nothing but jumps leading to it, and a disassembler takes such a block for a
// function. Taking it for one spoils two functions: the block, which cannot be drafted alone, and its owner, which seems to
// jump out of itself.
//
// An address is a fragment when nothing calls it and nothing holds its address, some function jumps to it, and there is a sign
// that it goes on with that function's work: a conditional jump leads to it (a compiler never writes one to another function),
// or it reads a register that a function cannot expect to hold anything, or it takes more off the stack than it put there.
// A function that is only ever reached by a tail jump shows none of these and stays one.
func Fragments(img Image, starts []uint32) map[uint32]bool {
	p := &Program{img: img, starts: map[uint32]bool{}, cache: map[uint32]*inst{}}
	p.lo, p.hi = img.CodeRange()
	for _, a := range starts {
		p.starts[a] = true
	}
	used, jumped, conditional := map[uint32]bool{}, map[uint32]bool{}, map[uint32]bool{}
	hold := func(v uint32) {
		if p.starts[v] {
			used[v] = true
		}
	}
	flows := map[uint32]*flow{}
	for _, a := range starts {
		f := p.flow(a)
		if f == nil {
			continue
		}
		flows[a] = f
		for _, b := range f.blocks {
			for _, x := range b {
				if x.rel && p.starts[x.to] && x.to != a {
					switch x.Op {
					case x86asm.CALL:
						used[x.to] = true
					case x86asm.JMP:
						jumped[x.to] = true
					default:
						jumped[x.to], conditional[x.to] = true, true
					}
				}
				for _, arg := range x.Args {
					if k, ok := arg.(x86asm.Imm); ok {
						hold(uint32(k)) //nolint:gosec // G115: a 32-bit immediate
					}
				}
			}
		}
		for _, to := range f.tables { // the ways of a switch lead to blocks, whatever else holds their address
			for _, t := range to {
				if p.starts[t] && t != a {
					jumped[t], conditional[t] = true, true
				}
			}
		}
	}
	// Addresses in the data: a table of functions, or one of handlers.
	for at := p.hi &^ 3; img.Contains(at); at += 4 {
		b, err := img.ReadAt(at, 4)
		if err != nil {
			continue
		}
		hold(binary.LittleEndian.Uint32(b))
	}
	out := map[uint32]bool{}
	for a := range jumped {
		if !used[a] && (conditional[a] || flows[a] != nil && goesOn(flows[a], a)) {
			out[a] = true
		}
	}
	return out
}

// goesOn reports whether the code at entry needs what only the middle of a function has: a value in a register that no
// caller passes one in, or something on the stack to take off.
func goesOn(f *flow, entry uint32) bool {
	type at struct {
		block   uint32
		written set
		depth   int
	}
	seen, work := map[uint32]bool{}, []at{{block: entry, written: 1<<ecx | 1<<edx | 1<<esp}}
	for len(work) > 0 {
		s := work[len(work)-1]
		if work = work[:len(work)-1]; seen[s.block] {
			continue
		}
		seen[s.block] = true
		for _, x := range f.blocks[s.block] {
			reads, writes := touches(x)
			switch x.Op {
			case x86asm.PUSH:
				reads = 0 // to save it
				s.depth += 4
			case x86asm.POP:
				if s.depth -= 4; s.depth < 0 {
					return true
				}
			case x86asm.ADD, x86asm.SUB:
				if k, ok := x.Args[1].(x86asm.Imm); ok && isRegister(x.Args[0], esp) {
					if x.Op == x86asm.ADD {
						k = -k
					}
					s.depth += int(k)
					// A call may have taken its arguments off itself, so only more than anything pushed here counts.
					if s.depth < 0 {
						return true
					}
				}
			case x86asm.LEAVE:
				if !s.written.has(ebp) {
					return true
				}
			case x86asm.MOV:
				if isRegister(x.Args[0], esp) {
					s.depth = 1 << 20
				}
			}
			if reads&^s.written != 0 {
				return true
			}
			s.written |= writes
		}
		for _, t := range f.next[s.block] {
			work = append(work, at{t, s.written, s.depth})
		}
	}
	return false
}

// Functions is where the program's functions begin: the addresses of its table that are no fragments, and those a call leads
// to that the table lacks, such as the stubs of a run-time library.
func Functions(img Image, table []uint32) (starts []uint32, fragments map[uint32]bool) {
	fragments = Fragments(img, table)
	have := map[uint32]bool{}
	for _, a := range table {
		have[a] = true
		if !fragments[a] {
			starts = append(starts, a)
		}
	}
	p := &Program{img: img, starts: map[uint32]bool{}, cache: map[uint32]*inst{}}
	p.lo, p.hi = img.CodeRange()
	for _, a := range starts {
		p.starts[a] = true
	}
	for i := 0; i < len(starts); i++ { // a function found this way can call another one
		f := p.flow(starts[i])
		if f == nil {
			continue
		}
		for _, l := range sortedBlocks(f) {
			for _, x := range f.blocks[l] {
				if x.Op == x86asm.CALL && x.rel && p.code(x.to) && !have[x.to] {
					have[x.to], p.starts[x.to] = true, true
					starts = append(starts, x.to)
				}
			}
		}
	}
	return starts, fragments
}
