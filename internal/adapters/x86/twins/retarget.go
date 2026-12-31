package twins

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// Skeleton decodes code, the bytes of the function at va, into its instructions with every number taken out: opcodes,
// registers and the form of each operand. The numbers come back in order: targets of calls and jumps that leave the
// function, displacements and immediates. Two instantiations of one template for types of different sizes have one
// skeleton and differ only in numbers. ok is false when the bytes do not decode.
func Skeleton(code []byte, va uint32) (key string, nums []uint32, ok bool) {
	var b strings.Builder
	end := va + uint32(len(code)) //nolint:gosec // G115: a function's extent fits in the 32-bit address space
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return "", nil, false
		}
		next := va + uint32(at+inst.Len) //nolint:gosec // G115: as above
		at += inst.Len
		if inst.Op == x86asm.NOP || inst.Op == x86asm.INT {
			continue
		}
		b.WriteString(inst.Op.String())
		for _, a := range inst.Args {
			switch x := a.(type) {
			case x86asm.Reg:
				b.WriteString(" " + x.String())
			case x86asm.Mem:
				fmt.Fprintf(&b, " [%d:%d+%d*%d]", x.Segment, x.Base, x.Scale, x.Index)
				nums = append(nums, uint32(x.Disp)) //nolint:gosec // G115: the displacement's 32 bits
			case x86asm.Imm:
				b.WriteString(" I")
				nums = append(nums, uint32(x)) //nolint:gosec // G115: the immediate's 32 bits
			case x86asm.Rel:
				target := next + uint32(int32(x)) //nolint:gosec // G115: two's complement wrap is the branch target
				if target >= va && target < end {
					b.WriteString(" L")
					continue
				}
				b.WriteString(" A")
				nums = append(nums, target)
			}
		}
		b.WriteByte(';')
	}
	return b.String(), nums, true
}

// Retarget compares the numbers of two functions of one skeleton. Addresses pair up by place; every other difference is
// an offset or a size that changed, and delta is the change seen most often (0 when none). inFrom and inTo say whether a
// number is an address in the program of from and of to, which are two programs when from is a donor's. ok is false
// when one address would map to two.
func Retarget(from, to []uint32, inFrom, inTo func(uint32) bool) (pairs map[uint32]uint32, delta int, ok bool) {
	if len(from) != len(to) {
		return nil, 0, false
	}
	pairs = map[uint32]uint32{}
	seen := map[int]int{}
	for i, a := range from {
		b := to[i]
		switch {
		case inFrom(a) && inTo(b):
			if old, have := pairs[a]; have && old != b {
				return nil, 0, false
			}
			pairs[a] = b
		case a != b:
			d := int(int32(b - a)) //nolint:gosec // G115: a signed difference
			seen[d]++
			if seen[d] > seen[delta] || delta == 0 {
				delta = d
			}
		}
	}
	return pairs, delta, true
}

var padding = regexp.MustCompile(`(\bchar \w+)\[(0[xX][0-9a-fA-F]+|[0-9]+)\]`)

// Resize adds delta bytes to every char array of src, the members that stand for a type's unknown size. An array that
// would not keep a positive length is left as it is.
func Resize(src string, delta int) string {
	if delta == 0 {
		return src
	}
	return padding.ReplaceAllStringFunc(src, func(m string) string {
		p := padding.FindStringSubmatch(m)
		n, err := strconv.ParseInt(p[2], 0, 32)
		if err != nil || int(n)+delta <= 0 {
			return m
		}
		return fmt.Sprintf("%s[%d]", p[1], int(n)+delta)
	})
}
