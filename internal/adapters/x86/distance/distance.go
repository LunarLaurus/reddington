// Package distance measures how near the code a compiler made is to a function of a 32-bit x86 target, whatever block lies
// where. It is what the permuter (internal/permute) follows in an x86 project. It never decides: the gate says what is equal.
package distance

import (
	"encoding/binary"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/permute"
)

// Code is what a function's instructions are, whatever block lies where: how often each instruction occurs, how often with
// its registers left out, and how often one follows another. An address counts as "some address": which one it has to be is
// the gate's business.
type Code struct {
	exact, blind, pairs, blindPairs map[string]int
	before, blindBefore             string         // the instruction in front, inside one block
	names                           map[string]int // what uses which address
	ways                            map[string]int // where each conditional jump goes, by the instruction it finds there
	order                           []placed
}

// placed is an instruction and its offset in the compiled function.
type placed struct {
	exact string
	blind string
	pair  string // with the one in front
	at    int
}

// Image is the part of the target the measure reads.
type Image interface {
	ReadAt(address uint32, n int) ([]byte, error)
	Contains(address uint32) bool
}

// marker stands for an address that a relocation supplies.
const marker = 0x7fff0000

func newCode() *Code {
	return &Code{exact: map[string]int{}, blind: map[string]int{}, pairs: map[string]int{}, blindPairs: map[string]int{},
		names: map[string]int{}, ways: map[string]int{}}
}

func (c *Code) add(exact, blind string, ends bool) {
	c.exact[exact]++
	c.blind[blind]++
	p := placed{exact: exact, blind: blind}
	if c.before != "" {
		p.pair = c.before + "\n" + exact
		c.pairs[p.pair]++
		c.blindPairs[c.blindBefore+"\n"+blind]++
	}
	c.order = append(c.order, p)
	if c.before, c.blindBefore = exact, blind; ends {
		c.before = ""
	}
}

// sameJump names a conditional jump and its opposite alike, because the two sides may lay their blocks out differently.
var sameJump = map[x86asm.Op]x86asm.Op{x86asm.JNE: x86asm.JE, x86asm.JGE: x86asm.JL, x86asm.JG: x86asm.JLE,
	x86asm.JAE: x86asm.JB, x86asm.JA: x86asm.JBE, x86asm.JNS: x86asm.JS, x86asm.JNP: x86asm.JP, x86asm.JNO: x86asm.JO}

func conditional(op x86asm.Op) bool {
	switch op {
	case x86asm.JE, x86asm.JL, x86asm.JLE, x86asm.JB, x86asm.JBE, x86asm.JS, x86asm.JP, x86asm.JO:
		return true
	}
	_, ok := sameJump[op]
	return ok
}

func regClass(r x86asm.Reg) string {
	switch {
	case r >= x86asm.AL && r <= x86asm.R15B:
		return "r8"
	case r >= x86asm.AX && r <= x86asm.R15W:
		return "r16"
	case r >= x86asm.EAX && r <= x86asm.R15L:
		return "r32"
	}
	return r.String()
}

// spelled writes an instruction with its addresses left out, once with its registers and once without.
func spelled(in x86asm.Inst, address func(uint32) bool) (string, string) {
	var e, b strings.Builder
	both := func(s string) { e.WriteString(s); b.WriteString(s) }
	both(in.Op.String())
	if in.Prefix[0] != 0 {
		for _, p := range in.Prefix {
			if q := p &^ (x86asm.PrefixImplicit | x86asm.PrefixIgnored); q == x86asm.PrefixREP || q == x86asm.PrefixREPN {
				both(".rep")
			}
		}
	}
	reg := func(r x86asm.Reg) { e.WriteString(r.String()); b.WriteString(regClass(r)) }
	value := func(v int64) {
		if address(uint32(v)) { //nolint:gosec // G115: a 32-bit program's value
			both("A")
		} else {
			both(strconv.FormatInt(v, 10))
		}
	}
	for _, a := range in.Args {
		if a == nil {
			break
		}
		both(" ")
		switch x := a.(type) {
		case x86asm.Reg:
			reg(x)
		case x86asm.Imm:
			value(int64(x))
		case x86asm.Mem:
			both(strconv.Itoa(in.MemBytes) + "[")
			if x.Base != 0 {
				reg(x.Base)
			}
			if x.Index != 0 {
				both("+")
				reg(x.Index)
				both("*" + strconv.Itoa(int(x.Scale)))
			}
			both("+")
			value(x.Disp)
			both("]")
		case x86asm.Rel:
			both("rel")
		}
	}
	return e.String(), b.String()
}

func (c *Code) instruction(in x86asm.Inst, address func(uint32) bool, leaves bool) {
	switch {
	case in.Op == x86asm.NOP:
	case conditional(in.Op):
		op := in.Op
		if o, ok := sameJump[op]; ok {
			op = o
		}
		c.add(op.String(), op.String(), true)
	case in.Op == x86asm.JMP && !leaves:
		c.before = ""
	case in.Op == x86asm.JMP:
		c.add("leave", "leave", true)
	default:
		e, b := spelled(in, address)
		c.add(e, b, in.Op == x86asm.RET)
	}
}

// ObjectCode reads the instructions of a compiled function.
func ObjectCode(f object.Function) *Code {
	c := newCode()
	code := append([]byte(nil), f.Bytes...)
	fixed := map[int]bool{}
	for _, fx := range f.Fixups {
		if fx.Width == 4 && int(fx.Offset)+4 <= len(code) {
			fixed[int(fx.Offset)] = true
			if !fx.Relative {
				binary.LittleEndian.PutUint32(code[fx.Offset:], marker)
			}
		}
	}
	isAddress := func(v uint32) bool { return v == marker }
	steps := map[uint32]step{}
	table := map[int]bool{}
	for _, fx := range f.Fixups {
		if fx.Width == 4 && !fx.Relative {
			table[int(fx.Offset)] = true
		}
	}
	for at := 0; at < len(code) && !table[at]; { // no instruction begins with an address: that is a switch's table behind the code
		in, err := x86asm.Decode(code[at:], 32)
		if err != nil {
			break // a table behind the code
		}
		leaves := false
		if in.Op == x86asm.JMP {
			_, direct := in.Args[0].(x86asm.Rel)
			leaves = !direct || fixed[at+in.Len-4]
		}
		if n := len(c.order); in.Op != x86asm.INT {
			if c.instruction(in, isAddress, leaves); len(c.order) > n {
				c.order[n].at = at
			}
		}
		for _, fx := range f.Fixups {
			o := int(fx.Offset)
			if o < at || o >= at+in.Len || fx.Width != 4 || o+4 > len(f.Bytes) {
				continue
			}
			if a, ok := family.AddressFromName(fx.Symbol); ok {
				if !fx.Relative {
					a += binary.LittleEndian.Uint32(f.Bytes[o:]) + fx.Displacement
				}
				c.uses(in.Op, a)
			}
		}
		_, text := spelled(in, isAddress)
		s := step{op: in.Op, text: text, next: uint32(at + in.Len)} //nolint:gosec // G115: inside a function
		if rel, ok := in.Args[0].(x86asm.Rel); ok && !leaves && in.Op != x86asm.CALL {
			s.jump, s.to = true, uint32(at+in.Len+int(rel)) //nolint:gosec // G115: as above
		}
		steps[uint32(at)] = s //nolint:gosec // G115: as above
		at += in.Len
	}
	c.direct(steps)
	return c
}

// uses counts an instruction that holds an address.
func (c *Code) uses(op x86asm.Op, address uint32) { c.names[fmt.Sprintf("%s %08x", op, address)]++ }

// step is an instruction as ways needs it.
type step struct {
	op       x86asm.Op
	text     string
	next, to uint32 // to is 0 when it does not jump, or leaves
	jump     bool
}

// direct notes for each conditional jump what runs when its condition holds and what runs when not. A jump and its opposite
// with the ways exchanged are the same.
func (c *Code) direct(steps map[uint32]step) {
	first := func(at uint32) string {
		for range 16 {
			s, ok := steps[at]
			if !ok {
				return ""
			}
			if s.jump && !conditional(s.op) && s.to != 0 {
				at = s.to
				continue
			}
			return s.text
		}
		return ""
	}
	for _, s := range steps {
		if !conditional(s.op) {
			continue
		}
		op, yes, no := s.op, first(s.to), first(s.next)
		if o, ok := sameJump[op]; ok {
			op, yes, no = o, no, yes
		}
		c.ways[op.String()+"\n"+yes+"\n"+no]++
	}
}

// TargetCode reads the instructions of the target's function at address, following its jumps to wherever they lead. start
// says which addresses are known to be other functions.
func TargetCode(img Image, address uint32, start func(uint32) bool) *Code {
	c := newCode()
	work, seen := []uint32{address}, map[uint32]bool{}
	steps := map[uint32]step{}
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		c.before = ""
		for !seen[at] && len(seen) < 20000 {
			seen[at] = true
			var in x86asm.Inst
			ok := false
			for n := 15; n > 0 && !ok; n -= 7 { // less near the end of the image
				if raw, err := img.ReadAt(at, n); err == nil {
					d, err := x86asm.Decode(raw, 32)
					in, ok = d, err == nil
				}
			}
			if !ok {
				break
			}
			next := at + uint32(in.Len) //nolint:gosec // G115: at most 15
			to, direct := next, false
			if rel, is := in.Args[0].(x86asm.Rel); is {
				to, direct = next+uint32(rel), true //nolint:gosec // G115: 32-bit address arithmetic
			}
			leaves := in.Op == x86asm.JMP && (!direct || to != address && start(to))
			c.instruction(in, img.Contains, leaves)
			for _, a := range in.Args {
				switch x := a.(type) {
				case x86asm.Imm:
					if v := uint32(x); img.Contains(v) { //nolint:gosec // G115: a 32-bit program's value
						c.uses(in.Op, v)
					}
				case x86asm.Mem:
					if v := uint32(x.Disp); img.Contains(v) { //nolint:gosec // G115: as above
						c.uses(in.Op, v)
					}
				}
			}
			if direct && (leaves || in.Op == x86asm.CALL) {
				c.uses(in.Op, to)
			}
			_, text := spelled(in, img.Contains)
			s := step{op: in.Op, text: text, next: next}
			if direct && !leaves && in.Op != x86asm.CALL {
				s.jump, s.to = true, to
			}
			steps[at] = s
			switch {
			case in.Op == x86asm.RET || leaves:
				at = 0
			case in.Op == x86asm.JMP:
				at = to
				continue
			case conditional(in.Op):
				work = append(work, to)
			}
			if at == 0 {
				break
			}
			at = next
		}
	}
	c.direct(steps)
	return c
}

func difference(a, b map[string]int) int {
	n := 0
	for k, x := range a {
		if d := x - b[k]; d > 0 {
			n += d
		} else {
			n -= d
		}
	}
	for k, x := range b {
		if _, both := a[k]; !both {
			n += x
		}
	}
	return n
}

// more counts what a has and b has not. An address without a name that tells it, such as an import's, is in neither.
func more(a, b map[string]int) int {
	n := 0
	for k, x := range a {
		n += max(x-b[k], 0)
	}
	return n
}

// Distance is how far two functions' instructions are apart: 0 when both run the same instructions in the same order. A wrong
// address and a jump that goes the wrong way weigh little too, but without them the search took such a function for equal. A wrong instruction weighs most and a wrong order less. A wrong register weighs little: one value that
// lands in another register changes the name in every instruction that uses it, and usually rights itself with the rest.
func (c *Code) Distance(o *Code) float64 {
	return 3*float64(difference(c.blind, o.blind)) + float64(difference(c.blindPairs, o.blindPairs)) +
		0.25*float64(difference(c.exact, o.exact)) + 0.125*float64(difference(c.pairs, o.pairs)) +
		0.25*float64(more(c.names, o.names)) + 0.5*float64(difference(c.ways, o.ways))
}

// Wrong says where the function has what the target has not: how much is wrong with the instruction at each offset. An
// instruction that occurs more often than in the target counts at each of its places, shared between them.
func (c *Code) Wrong(target *Code) map[int]float64 {
	out := map[int]float64{}
	for _, p := range c.order {
		if d := c.blind[p.blind] - target.blind[p.blind]; d > 0 {
			out[p.at] += 4 * float64(d) / float64(c.blind[p.blind])
		}
		if d := c.exact[p.exact] - target.exact[p.exact]; d > 0 {
			out[p.at] += 0.5 * float64(d) / float64(c.exact[p.exact])
		}
		if d := c.pairs[p.pair] - target.pairs[p.pair]; p.pair != "" && d > 0 {
			out[p.at] += 0.25 * float64(d) / float64(c.pairs[p.pair])
		}
	}
	return out
}

// SameInstructions reports whether both functions have the same instructions, in any order.
func (c *Code) SameInstructions(o *Code) bool { return difference(c.exact, o.exact) == 0 }

// Shape is a text that functions with the same instructions share, registers left out. It finds the candidates for one
// source in another program.
func (c *Code) Shape() string {
	keys := make([]string, 0, len(c.blind))
	for k := range c.blind {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + " x" + strconv.Itoa(c.blind[k]) + "\n")
	}
	return b.String()
}

// Against is a function's code measured against the target's.
type Against struct{ Code, Target *Code }

// Same implements permute.Measure.
func (a Against) Same() bool { return a.Code.SameInstructions(a.Target) }

// Distance implements permute.Measure.
func (a Against) Distance() float64 { return a.Code.Distance(a.Target) }

// Wrong implements permute.Measure.
func (a Against) Wrong() map[int]float64 { return a.Code.Wrong(a.Target) }

var _ permute.Measure = Against{}
