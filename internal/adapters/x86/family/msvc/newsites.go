package msvc

import (
	"encoding/binary"
	"sort"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/pe"
)

// OperatorNewName is the decorated name of the global operator new(unsigned int).
const OperatorNewName = "??2@YAPAXI@Z"

// NewSite is one new-expression: the size pushed for operator new and the constructor called on the block it returned.
type NewSite = family.NewSite

// OperatorNew finds operator new by name: an export spelled ??2@YAPAXI@Z, and an import of that name (a program linked
// against the shared run-time library calls it through the import table). It returns the entry addresses and the import
// slots. A program that links the run-time library statically names neither, and the caller supplies the address.
func OperatorNew(exports []pe.Export, imports map[uint32]string) (direct, slots map[uint32]bool) {
	direct, slots = map[uint32]bool{}, map[uint32]bool{}
	for _, e := range exports {
		if e.Name == OperatorNewName && e.VA != 0 {
			direct[e.VA] = true
		}
	}
	for slot, name := range imports {
		if len(name) >= len(OperatorNewName) && name[len(name)-len(OperatorNewName):] == OperatorNewName {
			slots[slot] = true
		}
	}
	return direct, slots
}

// maxObject bounds the size a new-expression may push: a larger immediate is an address or a string, not a size.
const maxObject = 1 << 16

// maxWindow bounds how many instructions after the call to operator new are read to find the constructor call.
const maxWindow = 12

// executableBytes returns the bytes of every code section with its address.
func executableBytes(img *pe.Image) ([]section, error) {
	var out []section
	for _, s := range img.Sections {
		if !isCode(img, s.VA) {
			continue
		}
		n := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < n {
			n = s.VirtualSize
		}
		b, err := img.ReadAt(s.VA, int(n))
		if err != nil {
			return nil, err
		}
		out = append(out, section{va: s.VA, data: b})
	}
	return out, nil
}

// pushCall recognises "push N; call X" at the start of b: a 6A or 68 push of a positive size, then a direct call or a
// call through an import slot. It returns the length of both instructions, the size and the call's target (direct) or
// slot (indirect).
func pushCall(b []byte, va uint32) (length, size int, target uint32, indirect, ok bool) {
	le := binary.LittleEndian
	var at int
	switch {
	case len(b) >= 2 && b[0] == 0x6A && b[1] > 0 && b[1] < 0x80:
		size, at = int(b[1]), 2
	case len(b) >= 5 && b[0] == 0x68 && le.Uint32(b[1:]) > 0 && le.Uint32(b[1:]) < maxObject:
		size, at = int(le.Uint32(b[1:])), 5
	default:
		return 0, 0, 0, false, false
	}
	switch {
	case len(b) >= at+5 && b[at] == 0xE8:
		rel := int32(le.Uint32(b[at+1:]))                                 //nolint:gosec // G115: a signed displacement
		return at + 5, size, va + uint32(at+5) + uint32(rel), false, true //nolint:gosec // G115: wraps by design
	case len(b) >= at+6 && b[at] == 0xFF && b[at+1] == 0x15:
		return at + 6, size, le.Uint32(b[at+2:]), true, true
	}
	return 0, 0, 0, false, false
}

// NewSites finds every "push N; call operator new" in the code whose next calls hand the new block to a constructor:
// within a few instructions, a call with the block in ecx (copied there with mov). Operator new is a direct call to an
// address of direct, or a call through a slot of slots.
func NewSites(img *pe.Image, direct, slots map[uint32]bool) ([]NewSite, error) {
	secs, err := executableBytes(img)
	if err != nil {
		return nil, err
	}
	var out []NewSite
	for _, s := range secs {
		for at := 0; at < len(s.data); at++ {
			if s.data[at] != 0x6A && s.data[at] != 0x68 {
				continue
			}
			va := s.va + uint32(at) //nolint:gosec // G115: offset inside a section
			length, size, target, indirect, ok := pushCall(s.data[at:], va)
			if !ok || (indirect && !slots[target]) || (!indirect && !direct[target]) {
				continue
			}
			after := va + uint32(length) //nolint:gosec // G115: a small length
			if ctor, found := constructorAfter(s.data[at+length:], after); found {
				out = append(out, NewSite{Site: va, Size: size, Ctor: ctor})
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Site < out[j].Site })
	return out, nil
}

// NewCandidates counts the direct calls of the form "push N; call F" with a small N that pop their one argument within
// the next three instructions (add esp,4, or pop ecx as the optimiser writes it), by target F. Operator new takes one
// argument, a size, and the caller pops it, so in a program that names no operator new the most called such target is
// likely it. The count is a lead for the operator to check, never a result.
func NewCandidates(img *pe.Image) map[uint32]int {
	secs, err := executableBytes(img)
	if err != nil {
		return nil
	}
	out := map[uint32]int{}
	for _, s := range secs {
		for at := 0; at < len(s.data); at++ {
			if s.data[at] != 0x6A && s.data[at] != 0x68 {
				continue
			}
			va := s.va + uint32(at) //nolint:gosec // G115: offset inside a section
			length, _, target, indirect, ok := pushCall(s.data[at:], va)
			if !ok || indirect {
				continue
			}
			if popsOneArgument(s.data[at+length:]) {
				out[target]++
			}
		}
	}
	return out
}

// popsOneArgument reports whether one of the first three instructions of b removes a 4-byte argument from the stack.
func popsOneArgument(b []byte) bool {
	for n, at := 0, 0; n < 3 && at < len(b); n++ {
		inst, err := x86asm.Decode(b[at:], 32)
		if err != nil || inst.Len == 0 {
			return false
		}
		switch inst.Op {
		case x86asm.POP:
			if r, ok := inst.Args[0].(x86asm.Reg); ok && r == x86asm.ECX {
				return true
			}
		case x86asm.ADD:
			if r, ok := inst.Args[0].(x86asm.Reg); ok && r == x86asm.ESP {
				if imm, ok := inst.Args[1].(x86asm.Imm); ok && imm == 4 {
					return true
				}
			}
		case x86asm.RET, x86asm.JMP, x86asm.CALL, x86asm.PUSH:
			return false
		}
		at += inst.Len
	}
	return false
}

// constructorAfter reads the instructions after a call to operator new, following the block in eax through mov, and
// returns the target of the first direct call made with the block in ecx.
func constructorAfter(b []byte, va uint32) (uint32, bool) {
	holds := uint8(1) << 0 // eax
	for n, at := 0, 0; n < maxWindow && at < len(b); n++ {
		inst, err := x86asm.Decode(b[at:], 32)
		if err != nil || inst.Len == 0 {
			return 0, false
		}
		next := va + uint32(at+inst.Len) //nolint:gosec // G115: small
		switch inst.Op {
		case x86asm.CALL:
			rel, isRel := inst.Args[0].(x86asm.Rel)
			if isRel && holds>>1&1 == 1 {
				return next + uint32(rel), true //nolint:gosec // G115: wraps by design
			}
			return 0, false
		case x86asm.RET, x86asm.JMP:
			return 0, false
		case x86asm.MOV:
			dst, dstOK := inst.Args[0].(x86asm.Reg)
			src, srcOK := inst.Args[1].(x86asm.Reg)
			if dstOK && x86asm.EAX <= dst && dst <= x86asm.EDI {
				d := uint(dst - x86asm.EAX)
				holds &^= 1 << d
				if srcOK && x86asm.EAX <= src && src <= x86asm.EDI && holds>>uint(src-x86asm.EAX)&1 == 1 {
					holds |= 1 << d
				}
			}
		}
		at += inst.Len
	}
	return 0, false
}
