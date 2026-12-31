package twins

import (
	"encoding/binary"

	"golang.org/x/arch/x86/x86asm"
)

// Fixed is what the program's loader writes at a site: the address a relocation names, segment<<16 | offset.
type Fixed func(site int) (target uint32, ok bool)

// Mask16 is Mask for a 16-bit function at segment:offset va. It wildcards what a relocation covers, the displacement of a
// call or jump that leaves the function, each 16-bit immediate of 0x100 or more, and each 16-bit displacement of an operand that is not in the stack frame. The
// last says no segment: its Target is the offset alone.
func Mask16(code []byte, va uint32, fixed Fixed) (shape []byte, refs []Ref, ok bool) {
	shape = append([]byte(nil), code...)
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 16)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return nil, nil, false
		}
		taken := map[int]bool{}
		add := func(pos, length int, target uint32) {
			refs = append(refs, Ref{Offset: pos, Len: length, Target: target})
			clear(shape[pos : pos+length])
			for i := range length {
				taken[pos-at+i] = true
			}
		}
		if inst.Len == 5 && (code[at] == 0x9a || code[at] == 0xea) {
			// A far pointer: either one relocation covers both words, or one covers the selector and the offset is here.
			if target, found := fixed(at + 1); found {
				add(at+1, 4, target)
			} else if target, found := fixed(at + 3); found {
				add(at+1, 4, target&^0xffff|uint32(binary.LittleEndian.Uint16(code[at+1:])))
			}
		}
		for i := 0; i+2 <= inst.Len; i++ {
			if target, found := fixed(at + i); found && !taken[i] {
				add(at+i, 2, target)
			}
		}
		for _, a := range inst.Args {
			switch x := a.(type) {
			case x86asm.Rel:
				next := int(va&0xffff) + at + inst.Len
				target := (next + int(x)) & 0xffff
				from := int(va & 0xffff)
				if inst.PCRel == 2 && (target < from || target >= from+len(code)) && !taken[inst.PCRelOff] {
					add(at+inst.PCRelOff, 2, va&^0xffff|uint32(target))
				}
			case x86asm.Imm:
				// Without a relocation the offset of a table is an immediate like any other. It is wildcarded here, and
				// a twin that differs in it must still explain the difference with two names.
				v := uint16(x) //nolint:gosec // G115: the immediate as the 16 bits that encode it
				i := inst.Len - 2
				if v >= 0x100 && i > 0 && !taken[i] && !taken[i+1] && binary.LittleEndian.Uint16(code[at+i:]) == v {
					add(at+i, 2, uint32(v))
				}
			case x86asm.Mem:
				if x.Base == x86asm.BP || x.Disp == 0 {
					continue
				}
				v := uint16(x.Disp) //nolint:gosec // G115: the displacement as the 16 bits that encode it
				for i := 1; i+2 <= inst.Len; i++ {
					if !taken[i] && !taken[i+1] && binary.LittleEndian.Uint16(code[at+i:]) == v {
						add(at+i, 2, uint32(v))
						break
					}
				}
			}
		}
		at += inst.Len
	}
	return shape, refs, true
}
