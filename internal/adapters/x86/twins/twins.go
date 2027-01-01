// Package twins finds unmatched functions whose code equals a matched function's except for the addresses it refers to,
// and proposes the matched source for them with those addresses renamed. A twin is common in a C++ program: the same
// small accessor or forwarder compiled for several classes, or a template instantiated twice.
//
// The comparison works on the target's bytes alone. Each function is decoded, and the bytes that hold an address are
// wildcarded: the displacement of a call or jump that leaves the function, and any 32-bit displacement or immediate whose
// value lies in the image. Everything else, field offsets and small constants included, must be equal. A proposal is only a
// candidate: the gate compiles it and decides.
package twins

import (
	"encoding/binary"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	srcnames "reddington/internal/tools/headers"
)

// Ref is one wildcarded address in a function's bytes.
type Ref struct {
	// Offset and Len say where the address sits in the function's bytes.
	Offset, Len int
	// Target is the address it refers to.
	Target uint32
}

// Mask decodes code, the bytes of the function at va, and returns them with every address wildcarded (set to zero) and
// the addresses found, in the order they appear. inImage says whether a value is an address in the program. ok is false
// when the bytes do not decode.
func Mask(code []byte, va uint32, inImage func(uint32) bool) (shape []byte, refs []Ref, ok bool) {
	shape = append([]byte(nil), code...)
	end := va + uint32(len(code)) //nolint:gosec // G115: a function's extent fits in the 32-bit address space
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return nil, nil, false
		}
		next := va + uint32(at+inst.Len) //nolint:gosec // G115: as above
		taken := map[int]bool{}
		if inst.PCRelOff > 0 && inst.PCRel > 0 {
			for _, a := range inst.Args {
				rel, isRel := a.(x86asm.Rel)
				if !isRel {
					continue
				}
				target := next + uint32(int32(rel)) //nolint:gosec // G115: two's complement wrap is the branch target
				if target >= va && target < end {
					break // a branch inside the function: its shape must be equal
				}
				off := at + inst.PCRelOff
				refs = append(refs, Ref{Offset: off, Len: inst.PCRel, Target: target})
				clear(shape[off : off+inst.PCRel])
				taken[inst.PCRelOff] = true
			}
		}
		for _, a := range inst.Args {
			var v uint32
			switch x := a.(type) {
			case x86asm.Mem:
				v = uint32(x.Disp) //nolint:gosec // G115: a displacement is read as the address it encodes
			case x86asm.Imm:
				v = uint32(x) //nolint:gosec // G115: an immediate is read as the address it may encode
			default:
				continue
			}
			if v == 0 || !inImage(v) {
				continue
			}
			pos := findValue(code[at:at+inst.Len], v, taken, a)
			if pos < 0 {
				continue
			}
			taken[pos] = true
			refs = append(refs, Ref{Offset: at + pos, Len: 4, Target: v})
			clear(shape[at+pos : at+pos+4])
		}
		at += inst.Len
	}
	return shape, refs, true
}

// findValue finds the 4 bytes that encode v in one instruction's bytes, not at a position already taken. An immediate is
// encoded last, so it is searched from the end; a displacement from the start.
func findValue(inst []byte, v uint32, taken map[int]bool, arg x86asm.Arg) int {
	var want [4]byte
	binary.LittleEndian.PutUint32(want[:], v)
	match := func(i int) bool { return !taken[i] && string(inst[i:i+4]) == string(want[:]) }
	if _, isImm := arg.(x86asm.Imm); isImm {
		for i := len(inst) - 4; i >= 0; i-- {
			if match(i) {
				return i
			}
		}
		return -1
	}
	for i := 0; i+4 <= len(inst); i++ {
		if match(i) {
			return i
		}
	}
	return -1
}

// Pairs maps each address of the matched function to the twin's address at the same place. ok is false when the two
// lists differ in length or place, or one address of the matched function would map to two of the twin.
func Pairs(from, to []Ref) (map[uint32]uint32, bool) {
	if len(from) != len(to) {
		return nil, false
	}
	m := map[uint32]uint32{}
	for i := range from {
		if from[i].Offset != to[i].Offset || from[i].Len != to[i].Len {
			return nil, false
		}
		if old, seen := m[from[i].Target]; seen && old != to[i].Target {
			return nil, false
		}
		m[from[i].Target] = to[i].Target
	}
	return m, true
}

var (
	headerLine = regexp.MustCompile(`(?m)^// 0x([0-9a-fA-F]{8}) (MATCH|OPEN|NONMATCH)\b(.*)$`)
	addrName   = regexp.MustCompile(`\b(fn|g)_([0-9a-f]{8})\b`)
	sizeField  = regexp.MustCompile(`\bsize=\d+`)
)

// Rewrite turns the matched source src, the function at from, into the candidate for its twin at to of size bytes: the
// header's address and size, the function's own fn_ name, and every fn_ or g_ name of an address in pairs. A source with
// other than one header, or naming an address pairs does not hold, is refused, so a candidate never keeps a reference that
// belongs to the matched function.
func Rewrite(src string, from, to uint32, size int, pairs map[uint32]uint32) (string, error) {
	out, missing, err := Rebase(src, from, to, size, pairs)
	if err == nil && len(missing) > 0 {
		return "", fmt.Errorf("the source names %s, which the twin's code does not refer to", strings.Join(missing, ", "))
	}
	return out, err
}

// Rebase is Rewrite for a function that is only close to the matched one: a name whose address pairs does not hold is
// kept and returned in missing, for a search or a person to settle.
func Rebase(src string, from, to uint32, size int, pairs map[uint32]uint32) (string, []string, error) {
	// The donor's guessed name is its own: the twin is named by its address.
	src, err := srcnames.Unname(src)
	if err != nil {
		return "", nil, err
	}
	headers := headerLine.FindAllStringSubmatchIndex(src, -1)
	if len(headers) != 1 {
		return "", nil, fmt.Errorf("the source has %d header lines, want 1", len(headers))
	}
	h := headers[0]
	if got, _ := strconv.ParseUint(src[h[2]:h[3]], 16, 32); uint32(got) != from {
		return "", nil, fmt.Errorf("the header names 0x%s, not 0x%08x", src[h[2]:h[3]], from)
	}
	own := fmt.Sprintf("fn_%08x", from)
	if strings.Contains(src, "::"+own) && strings.Count(src, own) < 2 {
		return "", nil, fmt.Errorf("%s is a member function declared outside this file; a twin would need that declaration too", own)
	}
	header := fmt.Sprintf("// 0x%08x %s%s", to, src[h[4]:h[5]], sizeField.ReplaceAllString(src[h[6]:h[7]], fmt.Sprintf("size=%d", size)))
	body := src[:h[0]] + header + src[h[1]:]
	var missing []string
	out := addrName.ReplaceAllStringFunc(body, func(name string) string {
		parts := addrName.FindStringSubmatch(name)
		a, _ := strconv.ParseUint(parts[2], 16, 32)
		addr := uint32(a)
		switch {
		case addr == from:
			return fmt.Sprintf("%s_%08x", parts[1], to)
		case pairs != nil:
			if t, ok := pairs[addr]; ok {
				return fmt.Sprintf("%s_%08x", parts[1], t)
			}
		}
		missing = append(missing, name)
		return name
	})
	return out, missing, nil
}
