package draft

import (
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

// tailCopies is where the addresses of copied blocks start: above any code of a 32-bit program.
const tailCopies = 0xfff00000

// mostTail is the longest block that is copied.
const mostTail = 8

// flagsRead reports whether x uses the flags an earlier instruction left.
func flagsRead(x *inst) bool {
	return conditions[x.Op] != "" || strings.HasPrefix(x.Op.String(), "SET")
}

// splitTails gives each way into a block that begins by using the flags a copy of its own. The compiler merged those
// tails: each way made its own comparison, and the source that says so has one tail in each.
func splitTails(f *flow) {
	pred := map[uint32][]uint32{}
	for b, ts := range f.next {
		for _, t := range ts {
			pred[t] = append(pred[t], b)
		}
	}
	tabled := map[uint32]bool{}
	for _, ts := range f.tables {
		for _, t := range ts {
			tabled[t] = true
		}
	}
	var joins []uint32
	for b, code := range f.blocks {
		last := code[len(code)-1]
		if len(pred[b]) > 1 && !tabled[b] && len(code) <= mostTail && flagsRead(code[0]) &&
			(last.Op == x86asm.RET || last.Op == x86asm.JMP && last.rel) {
			joins = append(joins, b)
		}
	}
	sort.Slice(joins, func(i, j int) bool { return joins[i] < joins[j] })
	at := uint32(tailCopies)
	for _, b := range joins {
		ways := pred[b]
		sort.Slice(ways, func(i, j int) bool { return ways[i] < ways[j] })
		for _, q := range ways[1:] {
			from := f.blocks[q]
			end := *from[len(from)-1]
			if end.to == b {
				end.to = at
			}
			if end.next == b {
				end.next = at
			}
			f.blocks[q] = append(append([]*inst(nil), from[:len(from)-1]...), &end)
			ts := append([]uint32(nil), f.next[q]...)
			for i, t := range ts {
				if t == b {
					ts[i] = at
				}
			}
			f.next[q] = ts
			code := f.blocks[b]
			copied := make([]*inst, len(code))
			for i, x := range code {
				c := *x
				c.at = at + uint32(i) //nolint:gosec // G115: at most mostTail
				copied[i] = &c
			}
			for i := range copied[:len(copied)-1] {
				copied[i].next = copied[i+1].at
			}
			f.blocks[at] = copied
			f.next[at] = append([]uint32(nil), f.next[b]...)
			at += 2 * mostTail
		}
	}
}
