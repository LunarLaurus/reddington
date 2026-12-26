package draft

import (
	"math"
	"slices"

	"golang.org/x/arch/x86/x86asm"
)

// A compiler lowers a switch with few or sparse cases to a chain: it compares one register with zero, then takes from it
// step by step, and jumps away as the values it holds are used up. chain is such a run read back as the switch it was.
type chain struct {
	start int // how many instructions of the first block are not part of the chain
	reg   int
	arms  []chainArm // in the order of their targets
}

type chainArm struct {
	to     uint32
	values []int64
	other  bool // the default
}

// never stands for a jump on overflow, which such a chain makes and can not take.
const never = "never"

// mostCases bounds the values a chain is read into; a range wider than this is no switch.
const mostCases = 128

type span struct{ from, to int64 } // both ends in

// steps is how far x takes the register it names from the value the switch was on.
func steps(x *inst) (reg int, by int64, ok bool) {
	r, is := x.Args[0].(x86asm.Reg)
	if !is {
		return 0, 0, false
	}
	reg, size, _, known := register(r)
	if !known || size != 4 {
		return 0, 0, false
	}
	switch x.Op {
	case x86asm.DEC:
		return reg, 1, true
	case x86asm.INC:
		return reg, -1, true
	case x86asm.SUB, x86asm.ADD:
		k, imm := x.Args[1].(x86asm.Imm)
		if !imm {
			return 0, 0, false
		}
		if x.Op == x86asm.ADD {
			return reg, -int64(k), true
		}
		return reg, int64(k), true
	case x86asm.OR, x86asm.TEST:
		return reg, 0, x.Args[1] == x.Args[0]
	}
	return 0, 0, false
}

// taken is the values for which a jump on cond goes, when the register holds the value less k.
func taken(cond string, k int64) ([]span, bool) {
	lo, hi := int64(math.MinInt32), int64(math.MaxInt32)
	switch cond {
	case never:
		return nil, true
	case "==":
		return []span{{k, k}}, true
	case "!=":
		return []span{{lo, k - 1}, {k + 1, hi}}, true
	case "<", "<0":
		return []span{{lo, k - 1}}, true
	case "<=":
		return []span{{lo, k}}, true
	case ">":
		return []span{{k + 1, hi}}, true
	case ">=", ">=0":
		return []span{{k, hi}}, true
	}
	return nil, false
}

// split divides the values left into those of set and the rest.
func split(left, set []span) (in, out []span) {
	for _, a := range left {
		at := a.from
		for _, b := range set {
			from, to := max(a.from, b.from), min(a.to, b.to)
			if from > to {
				continue
			}
			in = append(in, span{from, to})
			if from > at {
				out = append(out, span{at, from - 1})
			}
			at = to + 1
		}
		if at <= a.to {
			out = append(out, span{at, a.to})
		}
	}
	return in, out
}

// chains finds the switches lowered to a chain among the blocks of f, and makes each one block that goes to its cases.
func (f *flow) readChains(entry uint32) {
	ways := map[uint32]int{}
	for _, ts := range f.next {
		for _, t := range ts {
			ways[t]++
		}
	}
	for _, head := range sortedBlocks(f) {
		code := f.blocks[head]
		if code == nil || conditions[code[len(code)-1].Op] == "" {
			continue
		}
		start := len(code) - 1
		reg, k := -1, int64(0)
		for start > 0 {
			r, by, ok := steps(code[start-1])
			if !ok || reg >= 0 && r != reg {
				break
			}
			reg, k, start = r, k+by, start-1
		}
		if reg < 0 {
			continue
		}
		left := []span{{math.MinInt32, math.MaxInt32}}
		got := map[uint32][]span{}
		var absorbed []uint32
		x, overflow, taking, jcc := code[len(code)-1], false, false, 0
		var end uint32
		for {
			cond := conditions[x.Op]
			set, ok := taken(cond, k)
			if !ok {
				left = nil
				break
			}
			overflow = overflow || cond == never
			var in []span
			in, left = split(left, set)
			if len(in) > 0 {
				got[x.to] = append(got[x.to], in...)
			}
			jcc++
			end = x.next
			b := f.blocks[end]
			if b == nil || end == entry || ways[end] != 1 || conditions[b[len(b)-1].Op] == "" {
				break
			}
			by, all, moved := int64(0), true, false
			for _, y := range b[:len(b)-1] {
				r, n, ok := steps(y)
				all = all && ok && r == reg
				by, moved = by+n, moved || n != 0
			}
			if !all {
				break
			}
			k, taking = k+by, taking || moved
			absorbed = append(absorbed, end)
			x = b[len(b)-1]
		}
		if left == nil || jcc < 2 || !overflow && !taking {
			continue
		}
		got[end] = append(got[end], left...)
		if c := arms(got); c != nil {
			c.start, c.reg = start, reg
			for _, a := range absorbed {
				delete(f.blocks, a)
				delete(f.next, a)
			}
			f.next[head] = nil
			for _, a := range c.arms {
				f.next[head] = append(f.next[head], a.to)
			}
			f.chains[code[len(code)-1].at] = c
		}
	}
}

// arms turns the values that go to each target into cases and one default, or nil when they are no switch.
func arms(got map[uint32][]span) *chain {
	c, others, total := &chain{}, 0, int64(0)
	targets := make([]uint32, 0, len(got))
	for to := range got {
		targets = append(targets, to)
	}
	slices.Sort(targets)
	for _, to := range targets {
		a := chainArm{to: to}
		for _, s := range got[to] {
			a.other = a.other || s.from == math.MinInt32 || s.to == math.MaxInt32
		}
		if a.other {
			others++
		} else {
			for _, s := range got[to] {
				if total += s.to - s.from + 1; total > mostCases {
					return nil
				}
				for v := s.from; v <= s.to; v++ {
					a.values = append(a.values, v)
				}
			}
			slices.Sort(a.values)
		}
		c.arms = append(c.arms, a)
	}
	if others != 1 || total == 0 {
		return nil
	}
	return c
}
