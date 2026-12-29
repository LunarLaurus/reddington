package draft

import (
	"sort"

	"golang.org/x/arch/x86/x86asm"
)

// compareInLine is a strcmp or a memcmp that the compiler wrote in line. Visual C++ turns the call into a loop of its own and
// blocks that make -1, 0 or 1 out of the flags. Read as blocks they become a loop no source had.
type compareInLine struct {
	name   string
	a, b   int // the registers that hold the arguments
	result int
	writes set
}

// idioms puts one instruction in the place of each comparison of strings or memory.
func (f *flow) idioms() {
	pred := map[uint32][]uint32{}
	for b, ts := range f.next {
		for _, t := range ts {
			pred[t] = append(pred[t], b)
		}
	}
	at := make([]uint32, 0, len(f.blocks))
	for b := range f.blocks {
		at = append(at, b)
	}
	sort.Slice(at, func(i, j int) bool { return at[i] < at[j] })
	f.halves(at, pred)
	for _, sign := range at {
		result, ok := signs(body(f.blocks[sign]))
		if !ok {
			continue
		}
		var from []uint32
		for _, b := range pred[sign] {
			from = append(from, f.before(b, pred)...)
		}
		if len(from) == 1 {
			f.memcmp(from[0], sign, result)
			continue
		}
		if len(from) == 2 {
			sort.Slice(from, func(i, j int) bool { return from[i] < from[j] })
			if !f.strcmp(from[0], from[1], sign, result) {
				f.strcmp(from[1], from[0], sign, result)
			}
		}
	}
}

// halves reads "sar r,1; jns on; adc r,0", which Borland's and Watcom's compilers write for a signed division by two.
func (f *flow) halves(at []uint32, pred map[uint32][]uint32) {
	for _, b := range at {
		code := f.blocks[b]
		n := len(code)
		if n < 2 || code[n-1].Op != x86asm.JNS || code[n-2].Op != x86asm.SAR || !holds(code[n-2], 1) {
			continue
		}
		on, fix := code[n-1].to, code[n-1].next
		add := body(f.blocks[fix])
		if len(add) != 1 || add[0].Op != x86asm.ADC || add[0].Args[0] != code[n-2].Args[0] || !holds(add[0], 0) ||
			len(pred[fix]) != 1 || len(f.next[fix]) != 1 || f.next[fix][0] != on {
			continue
		}
		halved := *code[n-2] // a copy: the program keeps one instruction for each address
		halved.half, halved.next = true, on
		f.blocks[b] = append(code[:n-2:n-2], &halved)
		f.next[b] = []uint32{on}
		delete(f.blocks, fix)
		delete(f.next, fix)
	}
}

// signs reads "sbb eax,eax; sbb eax,-1", which makes -1 or 1 out of the carry. The compiler may have put a pop between them,
// and a copy of the code that uses the result behind them.
func signs(code []*inst) (result int, ok bool) {
	at := 0
	for at < len(code) && code[at].Op == x86asm.POP {
		at++
	}
	if at >= len(code) || code[at].Op != x86asm.SBB || code[at].Args[0] != code[at].Args[1] {
		return 0, false
	}
	r := code[at].Args[0]
	for at++; at < len(code) && code[at].Op == x86asm.POP && code[at].Args[0] != r; {
		at++
	}
	if at >= len(code) || code[at].Op != x86asm.SBB || code[at].Args[0] != r || !holds(code[at], -1) {
		return 0, false
	}
	g, _ := r.(x86asm.Reg)
	n, size, _, known := register(g)
	return n, known && size == 4
}

// before is b, or what jumps to b when b is only a jump.
func (f *flow) before(b uint32, pred map[uint32][]uint32) []uint32 {
	if len(body(f.blocks[b])) > 0 {
		return []uint32{b}
	}
	var out []uint32
	for _, q := range pred[b] {
		if len(body(f.blocks[q])) > 0 {
			out = append(out, q)
		}
	}
	return out
}

// follow goes through blocks that are only a jump.
func (f *flow) follow(b uint32) uint32 {
	for i := 0; i < maxFollow && len(f.blocks[b]) > 0 && len(body(f.blocks[b])) == 0 && len(f.next[b]) == 1; i++ {
		b = f.next[b][0]
	}
	return b
}

const maxFollow = 8

// body is a block without the jump at its end.
func body(b []*inst) []*inst {
	if n := len(b); n > 0 && jumps(b[n-1].Op) {
		return b[:n-1]
	}
	return b
}

func holds(x *inst, k int64) bool {
	i, ok := x.Args[1].(x86asm.Imm)
	return ok && int64(i) == k
}

// other is where b goes when it does not go to one of the blocks given.
func (f *flow) other(b, not uint32) (uint32, bool) {
	if len(f.next[b]) != 2 {
		return 0, false
	}
	x, y := f.follow(f.next[b][0]), f.follow(f.next[b][1])
	switch {
	case x == not && y != not:
		return y, true
	case y == not && x != not:
		return x, true
	}
	return 0, false
}

// clears finds the instruction of b that sets the result to 0, with nothing but pops in front of it.
func (f *flow) clears(b uint32, result int) (int, bool) {
	for i, x := range f.blocks[b] {
		if x.Op == x86asm.POP {
			continue
		}
		if x.Op != x86asm.XOR || x.Args[0] != x.Args[1] {
			break
		}
		r, _ := x.Args[0].(x86asm.Reg)
		n, _, _, ok := register(r)
		return i, ok && n == result
	}
	return 0, false
}

// strcmp sees the loop that compares two characters each time round: first and second compare one each, and go to sign when
// they differ.
func (f *flow) strcmp(first, second, sign uint32, result int) bool {
	a, b, ok := compared(body(f.blocks[first]), 0)
	c, d, ok2 := compared(body(f.blocks[second]), 1)
	if !ok || !ok2 || a != c || b != d {
		return false
	}
	ended, ok := f.other(first, sign)
	if !ok || !tests(body(f.blocks[ended])) {
		return false
	}
	equal, ok := f.other(ended, second)
	if !ok {
		return false
	}
	zero, ok := f.clears(equal, result)
	if !ok {
		return false
	}
	step, ok := f.other(second, sign)
	code := body(f.blocks[step])
	if !ok || len(code) != 3 || !tests(code[2:]) {
		return false
	}
	for _, x := range code[:2] {
		r, isReg := x.Args[0].(x86asm.Reg)
		n, _, _, known := register(r)
		if !isReg || !known || x.Op != x86asm.ADD || !holds(x, 2) || n != a && n != b {
			return false
		}
	}
	if back, ok := f.other(step, equal); !ok || back != first {
		return false
	}
	// What follows is the code behind the zero. The copy of it behind the sign, if there is one, goes.
	c0 := &compareInLine{name: "strcmp", a: a, b: b, result: result, writes: 1 << result}
	for _, b := range []uint32{first, second, ended, step} {
		for _, x := range f.blocks[b] {
			_, w := touches(x)
			c0.writes |= w
		}
	}
	x := *f.blocks[equal][zero]
	x.Inst = x86asm.Inst{Op: x86asm.NOP}
	code = append([]*inst(nil), f.blocks[equal]...)
	code[zero] = &x
	f.blocks[equal] = code
	f.goOn(first, 0, equal, c0)
	f.sweep()
	return true
}

// compared reads "mov dl,[a]; mov bl,[b]; mov cl,dl; cmp dl,bl", or the form that compares with memory.
func compared(code []*inst, off int64) (a, b int, ok bool) {
	if len(code) < 3 || len(code) > 4 || code[len(code)-1].Op != x86asm.CMP {
		return 0, 0, false
	}
	var regs []int
	for _, x := range code {
		if x.Op != x86asm.MOV && x.Op != x86asm.CMP {
			return 0, 0, false
		}
		for _, g := range x.Args {
			m, isMem := g.(x86asm.Mem)
			if !isMem {
				continue
			}
			n, _, _, known := register(m.Base)
			if !known || m.Index != 0 || m.Disp != off || x.MemBytes != 1 {
				return 0, 0, false
			}
			regs = append(regs, n)
		}
	}
	if len(regs) != 2 || regs[0] == regs[1] {
		return 0, 0, false
	}
	return regs[0], regs[1], true
}

func tests(code []*inst) bool {
	return len(code) == 1 && code[0].Op == x86asm.TEST && code[0].Args[0] == code[0].Args[1]
}

// memcmp sees "xor eax,eax; repe cmpsb; je" with the block that makes the sign on the other way.
func (f *flow) memcmp(b, sign uint32, result int) {
	code := body(f.blocks[b])
	at := len(code) - 1
	for at > 0 && code[at].Op == x86asm.POP {
		at--
	}
	if at < 0 || code[at].Op != x86asm.CMPSB && code[at].Op != x86asm.CMPSD || code[at].rep != 0xf3 {
		return
	}
	on, ok := f.other(b, sign)
	if !ok {
		return
	}
	name := "memcmp"
	if code[at].Op == x86asm.CMPSD {
		name = "memcmp4"
	}
	f.goOn(b, at, on, &compareInLine{name: name, a: esi, b: edi, result: result, writes: 1<<result | 1<<ecx | 1<<esi | 1<<edi})
	f.sweep()
}

// goOn puts the comparison in the place of instruction at of block b, keeps what lies between it and the end of the block when
// that is not part of the comparison, and ends the block with a jump to on.
func (f *flow) goOn(b uint32, at int, on uint32, c *compareInLine) {
	old := f.blocks[b]
	last := old[len(old)-1]
	code := append([]*inst(nil), old[:at]...)
	code = append(code, &inst{Inst: x86asm.Inst{Op: x86asm.NOP}, at: old[at].at, next: old[at].next, inline: c})
	for _, x := range body(old)[at+1:] {
		if x.Op == x86asm.POP {
			code = append(code, x)
		}
	}
	f.blocks[b] = append(code, &inst{Inst: x86asm.Inst{Op: x86asm.JMP}, at: last.at, next: last.next, to: on, rel: true})
	f.next[b] = []uint32{on}
}

// sweep drops the blocks that nothing enters any more.
func (f *flow) sweep() {
	for changed := true; changed; {
		changed = false
		used := map[uint32]bool{f.entry: true}
		for b, ts := range f.next {
			for _, t := range ts {
				used[t] = used[t] || t != b
			}
		}
		for b := range f.blocks {
			if !used[b] {
				delete(f.blocks, b)
				delete(f.next, b)
				changed = true
			}
		}
	}
}
