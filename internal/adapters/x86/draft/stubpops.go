package draft

import (
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// decorated says how a function is called, from its decorated name: how many arguments it takes, whether it is called
// on an object, and whether it takes the arguments off the stack itself.
func decorated(name string) (n int, object, pops, ok bool) {
	rest, ok := strings.CutPrefix(name, "?")
	if !ok {
		return 0, false, false, false
	}
	d := &demangler{s: rest}
	special := d.take("?0") || d.take("?1") // a constructor or a destructor: it has no return type
	if !special && d.identifier() == "" {
		return 0, false, false, false
	}
	free := d.take("@")
	if !free && (d.identifier() == "" || !d.take("@")) {
		return 0, false, false, false
	}
	switch {
	case free && d.take("YG"):
		pops = true
	case free && d.take("YA"):
	case free:
		return 0, false, false, false
	case d.take("QAE"), d.take("QBE"), d.take("UAE"), d.take("UBE"), d.take("IAE"), d.take("IBE"), d.take("AAE"):
		object, pops = true, true
	case d.take("SG"), d.take("KG"), d.take("CG"):
		pops = true
	case d.take("SA"), d.take("KA"), d.take("CA"):
	default:
		return 0, false, false, false
	}
	if special {
		if !d.take("@") {
			return 0, false, false, false
		}
	} else {
		d.typ(true)
	}
	if !d.take("X") {
		for !d.bad && d.s != "" && !d.take("@") {
			if d.s[0] == 'Z' { // any number of further arguments
				return 0, false, false, false
			}
			if d.s[0] >= '0' && d.s[0] <= '9' { // a parameter type seen before
				d.s, n = d.s[1:], n+1
				continue
			}
			d.typ(false)
			n++
		}
	}
	if d.bad || d.s != "Z" {
		return 0, false, false, false
	}
	return n, object, pops, true
}

// stubShape is how a stub is called when it jumps to an imported function whose name says it.
func (p *Program) stubShape(a uint32) (*shape, bool) {
	x := p.inst(a)
	if x == nil || x.Op != x86asm.JMP {
		return nil, false
	}
	m, ok := x.Args[0].(x86asm.Mem)
	if !ok || m.Base != 0 || m.Index != 0 {
		return nil, false
	}
	n, object, pops, ok := decorated(p.imports[uint32(m.Disp)]) //nolint:gosec // G115: an address
	if !ok {
		return nil, false
	}
	known := &shape{ecx: object, stack: n}
	if pops {
		known.pops = 4 * n
	}
	return known, true
}
