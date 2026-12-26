package gate

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/family"
)

// learner finds out which addresses the names of a source stand for in another program. The source was written for a
// function of one program, and its names spell that program's addresses. Where the other program runs the same
// instructions, what it has in the place of each name is that name's address there.
type learner struct {
	resolver symbolResolver
	start    func(uint32) bool
	found    map[string]uint32
}

func (l *learner) address(symbol string) (uint32, bool) {
	if symbol == "" {
		return 0, false
	}
	if l.resolver.names != nil {
		return l.resolver.names(symbol)
	}
	return family.AddressFromName(symbol)
}

func (l *learner) names(symbol string) bool { _, ok := l.address(symbol); return ok }

// take remembers what a name stands for. One name stands for one address.
func (l *learner) take(symbol string, addr uint32) string {
	if have, ok := l.found[symbol]; ok && have != addr {
		return fmt.Sprintf("%q would stand for 0x%08x and for 0x%08x", symbol, have, addr)
	}
	l.found[symbol] = addr
	return ""
}

// leaving follows the target's jumps from at until one enters another function.
func (l *learner) leaving(m *moved, at uint32) (uint32, bool) {
	for i := 0; i < maxJumpChain; i++ {
		y, _, fault := m.decodeTarget(at)
		if fault != "" || y.Op != x86asm.JMP {
			return 0, false
		}
		rel, ok := y.Args[0].(x86asm.Rel)
		if !ok {
			return 0, false
		}
		at += uint32(y.Len) + uint32(rel) //nolint:gosec // G115: 32-bit address arithmetic
		if l.start(at) {
			return at, true
		}
	}
	return 0, false
}

// Learn compares a compiled function with the function of size bytes at address of another program, and returns what each name that
// spells an address stands for there: the address it spells, and the one in this program. It fails when the two do not run
// the same instructions, or when one name would have to be two things. start says where this program's functions begin.
func (v *Variants) Learn(x Variant, address uint32, size int, start func(uint32) bool) (map[uint32]uint32, bool) {
	l := &learner{resolver: v.syms, start: start, found: map[string]uint32{}}
	if _, _, equal := walkMoved(x.obj, x.Function, address, size, v.img, v.syms, l); !equal {
		return nil, false
	}
	out := map[uint32]uint32{}
	for symbol, here := range l.found {
		there, _ := l.address(symbol)
		if have, ok := out[there]; ok && have != here {
			return nil, false
		}
		out[there] = here
	}
	return out, true
}
