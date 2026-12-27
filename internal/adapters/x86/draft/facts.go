package draft

import "golang.org/x/arch/x86/x86asm"

// Facts is what a function's code shows without reading it as C.
type Facts struct {
	At      []uint32        // its instructions, those of blocks that were moved away included
	Calls   []uint32        // the functions it calls or leaves for, once for each place
	Data    map[uint32]bool // the addresses of the program that it names, functions and labels left out
	Numbers map[int64]int   // the other constants of ten and more, and how often each stands there
	Words   bool            // it steps half a register with "inc cx", see csrc.File
}

// Facts reads one function, or gives nil when its flow is not known.
func (p *Program) Facts(entry uint32) *Facts {
	f := p.flows[entry]
	if f == nil {
		return nil
	}
	out := &Facts{Data: map[uint32]bool{}, Numbers: map[int64]int{}}
	number := func(v int64) {
		a := uint32(v) //nolint:gosec // G115: an address is taken as one
		switch {
		case p.code(a):
		case a >= 0x10000 && p.img.Contains(a):
			out.Data[a] = true
		case v > 9:
			out.Numbers[v]++
		}
	}
	for _, b := range sortedBlocks(f) {
		for _, x := range f.blocks[b] {
			out.At = append(out.At, x.at)
			if x.rel && (x.Op == x86asm.CALL || p.leaves(x, entry)) {
				out.Calls = append(out.Calls, x.to)
				continue
			}
			if r, ok := x.Args[0].(x86asm.Reg); ok && (x.Op == x86asm.INC || x.Op == x86asm.DEC) && r >= x86asm.AX && r <= x86asm.DI {
				out.Words = true
			}
			for _, a := range x.Args {
				switch a := a.(type) {
				case x86asm.Mem:
					number(a.Disp)
				case x86asm.Imm:
					number(int64(a))
				}
			}
		}
	}
	return out
}
