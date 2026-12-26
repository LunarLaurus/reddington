package draft

import "golang.org/x/arch/x86/x86asm"

// widened is x as the instruction on the whole argument when x tests or changes, by a constant, one byte or word inside an
// argument. A compiler narrows `flags & 0x800` to the byte that holds the bit; the source says the whole value.
func widened(x *inst) *inst {
	switch x.Op {
	case x86asm.TEST, x86asm.AND, x86asm.OR, x86asm.XOR:
	default:
		return x
	}
	m, mem := x.Args[0].(x86asm.Mem)
	k, imm := x.Args[1].(x86asm.Imm)
	if !mem || !imm || m.Base != x86asm.EBP || m.Index != 0 || m.Disp < 8 || m.Disp%4 == 0 {
		return x
	}
	part := int(m.Disp % 4)
	if x.MemBytes < 1 || part+x.MemBytes > 4 {
		return x
	}
	mask := uint32(1)<<(8*x.MemBytes) - 1
	whole := (uint32(k) & mask) << (8 * part) //nolint:gosec // G115: the bits of the immediate
	if x.Op == x86asm.AND {
		whole |= ^(mask << (8 * part))
	}
	w := *x
	m.Disp -= int64(part)
	w.Args[0], w.Args[1] = m, x86asm.Imm(int32(whole)) //nolint:gosec // G115: the same bits
	w.MemBytes, w.DataSize = 4, 32
	return &w
}
