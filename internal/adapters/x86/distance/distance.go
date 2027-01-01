// Package distance measures how near the code a compiler made is to a function of a 32-bit x86 target, whatever block lies
// where. It is what the permuter (internal/permute) follows in an x86 project. It never decides: the gate says what is equal.
package distance

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"maps"
	"math"
	"slices"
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
	cases                           map[string]int // where each value of a switch goes, by the instruction it finds there
	ways                            map[string]int // where each conditional jump goes, by the instruction it finds there
	layout                          map[string]int // which instruction lies behind which, block ends included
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
		names: map[string]int{}, ways: map[string]int{}, cases: map[string]int{}, layout: map[string]int{}}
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
			// Where a local lies in the frame says nothing about the instruction: one local more or less moves every
			// other, so the blind form leaves a local's place out. An argument's place above ebp does not move.
			if x.Index == 0 && (x.Base == x86asm.ESP && x.Disp != 0 || x.Base == x86asm.EBP && x.Disp < 0) {
				e.WriteString(strconv.FormatInt(x.Disp, 10))
				b.WriteString("s")
			} else {
				value(x.Disp)
			}
			both("]")
		case x86asm.Rel:
			both("rel")
		}
	}
	return e.String(), b.String()
}

// fills reports whether an instruction does nothing. Visual C++ fills the gap in front of a loop or a jump table with
// such.
func fills(in x86asm.Inst) bool {
	to, ok := in.Args[0].(x86asm.Reg)
	if !ok {
		return false
	}
	switch from := in.Args[1].(type) {
	case x86asm.Reg:
		return in.Op == x86asm.MOV && from == to
	case x86asm.Mem:
		return in.Op == x86asm.LEA && from.Base == to && from.Index == 0 && from.Disp == 0
	}
	return false
}

func (c *Code) instruction(in x86asm.Inst, address func(uint32) bool, leaves bool) {
	switch {
	case in.Op == x86asm.NOP, fills(in):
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
	// __except_list is not an address of the program: the linker puts 0 there, the offset of the exception list in the
	// thread's block (fs:[0]). Read as an address it was a fault in every function with a handler.
	kept := f.Fixups[:0:0]
	for _, fx := range f.Fixups {
		if fx.Symbol != "__except_list" {
			kept = append(kept, fx)
		}
	}
	f.Fixups = kept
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
	c.lay(steps)
	for at := 0; at < len(code); at++ {
		if s, ok := steps[uint32(at)]; ok && s.op == x86asm.JMP && !s.jump { //nolint:gosec // G115: inside a function
			c.arms(objectTable(f, at, int(s.next)-at, steps), steps)
		}
	}
	return c
}

// arm is an entry of a jump table: where it leads, and the values that take it.
type arm struct {
	to     uint32
	values []int
}

// arms notes the entries of a jump table, in their order, and where each value goes. The compiler numbers the entries
// as the source has the cases.
func (c *Code) arms(entries []arm, steps map[uint32]step) {
	for i, e := range entries {
		text := firstText(steps, e.to)
		c.ways[fmt.Sprintf("entry %d\n%s", i, text)]++
		for _, v := range e.values {
			c.cases[fmt.Sprintf("%d\n%s", v, text)]++
		}
	}
}

// objectTable reads the table that the jump at an offset goes through: the fixups into the function that follow each
// other, and the table of bytes that the instructions in front look the value up in.
func objectTable(f object.Function, at, size int, steps map[uint32]step) []arm {
	own := func(from, n int) (int, bool) { // where the one fixup in these bytes points, when that is inside the function
		for _, fx := range f.Fixups {
			if o := int(fx.Offset); o >= from && o < from+n && fx.Width == 4 && !fx.Relative && fx.Symbol == "" && fx.TargetSegment-1 == f.Segment && o+4 <= len(f.Bytes) {
				to := int(binary.LittleEndian.Uint32(f.Bytes[o:])+fx.Displacement) - int(f.Offset)
				return to, to >= 0 && to < len(f.Bytes)
			}
		}
		return 0, false
	}
	table, ok := own(at, size)
	if !ok {
		return nil
	}
	var out []arm
	for {
		to, ok := own(table, 1)
		if !ok {
			break
		}
		out = append(out, arm{to: uint32(to)}) //nolint:gosec // G115: inside a function
		table += 4
	}
	for back := at - 1; back >= max(0, at-16); back-- {
		s, ok := steps[uint32(back)] //nolint:gosec // G115: as above
		if !ok || s.op != x86asm.MOV && s.op != x86asm.MOVZX {
			continue
		}
		if index, ok := own(back, int(s.next)-back); ok {
			for i := 0; index+i < len(f.Bytes) && int(f.Bytes[index+i]) < len(out); i++ {
				k := f.Bytes[index+i]
				out[k].values = append(out[k].values, i)
			}
			return out
		}
	}
	for i := range out {
		out[i].values = []int{i}
	}
	return out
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

// firstText is the instruction that runs first from an address on, jumps left out.
func firstText(steps map[uint32]step, at uint32) string {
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

// direct notes for each conditional jump what runs when its condition holds and what runs when not. A jump and its opposite
// with the ways exchanged are the same.
func (c *Code) direct(steps map[uint32]step) {
	first := func(at uint32) string { return firstText(steps, at) }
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

// lay notes which instruction lies behind which, in address order. Two functions can run the same instructions in the same
// order along every path and still differ, because their blocks are placed differently: only this tells them apart.
func (c *Code) lay(steps map[uint32]step) {
	at := make([]uint32, 0, len(steps))
	for a, s := range steps {
		if s.op != x86asm.NOP && s.op != x86asm.INT {
			at = append(at, a)
		}
	}
	slices.Sort(at)
	for i := 1; i < len(at); i++ {
		c.layout[steps[at[i-1]].text+"\n"+steps[at[i]].text]++
	}
}

// TargetCode reads the instructions of the target's function at address, following its jumps to wherever they lead. start
// says which addresses are known to be other functions.
func TargetCode(img Image, address uint32, start func(uint32) bool) *Code {
	c := newCode()
	work, seen := []uint32{address}, map[uint32]bool{}
	steps := map[uint32]step{}
	var tables [][]arm
	last := map[uint32]selection{} // what was compared and looked up on the way to an address
	for len(work) > 0 {
		at := work[len(work)-1]
		work = work[:len(work)-1]
		c.before = ""
		sel := last[at]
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
			sel.see(in, img)
			if leaves && !direct {
				entries := sel.table(in, img)
				tables = append(tables, entries)
				for _, e := range entries {
					work = append(work, e.to)
				}
			}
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
				if _, ok := last[to]; !ok {
					last[to] = sel
				}
			}
			if at == 0 {
				break
			}
			at = next
		}
	}
	c.direct(steps)
	c.lay(steps)
	for _, t := range tables {
		c.arms(t, steps)
	}
	return c
}

// mostCases is the longest table of a switch that is followed.
const mostCases = 1024

// selection is what a switch is made of: the limit of the value that was compared last, and the table of bytes that a
// value was looked up in.
type selection struct {
	limit   int64
	limited bool
	index   uint32
}

func (s *selection) see(in x86asm.Inst, img Image) {
	switch in.Op {
	case x86asm.CMP:
		if k, ok := in.Args[1].(x86asm.Imm); ok {
			s.limit, s.limited, s.index = int64(k), true, 0
		}
	case x86asm.MOV, x86asm.MOVZX:
		if m, ok := in.Args[1].(x86asm.Mem); ok && in.MemBytes == 1 && m.Base != 0 && img.Contains(uint32(m.Disp)) { //nolint:gosec // G115: an address
			s.index = uint32(m.Disp) //nolint:gosec // G115: as above
		}
	}
}

// table reads the table that a switch jumps through. The blocks of its cases are reached in no other way.
func (s *selection) table(in x86asm.Inst, img Image) []arm {
	m, ok := in.Args[0].(x86asm.Mem)
	if !ok || m.Index == 0 || m.Base != 0 || m.Scale != 4 || !s.limited || s.limit < 0 || s.limit >= mostCases {
		return nil
	}
	var out []arm
	for i := int64(0); i <= s.limit; i++ {
		k := i
		if s.index != 0 {
			b, err := img.ReadAt(s.index+uint32(i), 1) //nolint:gosec // G115: below mostCases
			if err != nil {
				return nil
			}
			k = int64(b[0])
		}
		for int64(len(out)) <= k {
			b, err := img.ReadAt(uint32(m.Disp+4*int64(len(out))), 4) //nolint:gosec // G115: a 32-bit program's address
			if err != nil {
				return nil
			}
			to := binary.LittleEndian.Uint32(b)
			if !img.Contains(to) {
				return nil
			}
			out = append(out, arm{to: to})
		}
		out[k].values = append(out[k].values, int(i))
	}
	return out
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
		0.25*float64(more(c.names, o.names)) + 0.5*float64(difference(c.ways, o.ways)) + 0.1*float64(difference(c.cases, o.cases))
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
type Against struct {
	Code, Target *Code
	// Gap is how many bytes longer the compiled function is than the target's. Jumps count as nothing in the instructions,
	// so arms the wrong way round can differ in length alone.
	Gap int
}

// Same implements permute.Measure.
func (a Against) Same() bool { return a.Code.SameInstructions(a.Target) }

// layoutStep is what one pair of neighbouring instructions that the target does not have next to each other adds to the
// distance, and mostLayout the most that where the blocks lie can add: always less than one instruction that differs, and
// less than the tie that `port` tests for.
const (
	layoutStep = 0.0625
	mostLayout = 0.5
)

// Distance implements permute.Measure. When the instructions agree it still tells layouts apart, by a part of a step: a
// search that stands at 0 with other bytes would otherwise have nothing to follow.
func (a Against) Distance() float64 {
	d := a.Code.Distance(a.Target)
	if d == 0 {
		d = math.Min(layoutStep*float64(difference(a.Code.layout, a.Target.layout)), mostLayout)
	}
	return d + 0.25*math.Abs(float64(a.Gap))
}

// Wrong implements permute.Measure.
func (a Against) Wrong() map[int]float64 { return a.Code.Wrong(a.Target) }

// Key implements permute.Keyed: the instructions in their order, and where the jumps go.
func (a Against) Key() string {
	h := sha256.New()
	for _, p := range a.Code.order {
		_, _ = io.WriteString(h, p.exact+"\n")
	}
	for _, m := range []map[string]int{a.Code.ways, a.Code.names, a.Code.cases} {
		for _, k := range sortedKeys(m) {
			_, _ = fmt.Fprintf(h, "%s x%d\n", k, m[k])
		}
	}
	return string(h.Sum(nil))
}

func sortedKeys(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// mostLeft is how many instructions Left names.
const mostLeft = 6

// Left implements permute.Explained. It says in a few words what kind of difference is left: "order" when the
// instructions are the target's and only lie elsewhere, "registers" when they are but for their registers, and
// otherwise which instructions are too many (+) and which are missing (-). Functions with the same words want the same
// rewrite.
func (a Against) Left() string {
	left := a.instructionsLeft()
	if a.Gap != 0 {
		left += fmt.Sprintf("; size%+d", a.Gap)
	}
	return left
}

// instructionsLeft is Left without the difference in length.
func (a Against) instructionsLeft() string {
	if difference(a.Code.exact, a.Target.exact) == 0 {
		return "order"
	}
	if difference(a.Code.blind, a.Target.blind) == 0 {
		return "registers"
	}
	var out []string
	for _, side := range []struct {
		sign    string
		in, not map[string]int
	}{{"-", a.Target.blind, a.Code.blind}, {"+", a.Code.blind, a.Target.blind}} {
		for _, k := range sortedKeys(side.in) {
			if d := side.in[k] - side.not[k]; d > 1 {
				out = append(out, side.sign+strconv.Itoa(d)+"x "+k)
			} else if d == 1 {
				out = append(out, side.sign+k)
			}
		}
	}
	if n := len(out); n > mostLeft {
		out = append(out[:mostLeft], fmt.Sprintf("and %d more", n-mostLeft))
	}
	return strings.Join(out, "; ")
}

var (
	_ permute.Measure   = Against{}
	_ permute.Keyed     = Against{}
	_ permute.Explained = Against{}
)

// mostNames is how many ways of naming unknown addresses Named gives.
const mostNames = 6

// Named says which addresses of the target the unknown ones stand for: those that known does not know, such as the
// made-up address of a function that another project's source calls. An unknown address is one that the target uses
// with the same instructions as often, and the compiled code not at all. Where several fit, each way of giving them out
// is an answer.
func (a Against) Named(known func(uint32) bool) []map[uint32]uint32 {
	of := func(c *Code) map[uint32]string {
		by := map[uint32][]string{}
		for _, k := range sortedKeys(c.names) {
			op, hex, _ := strings.Cut(k, " ")
			if at, err := strconv.ParseUint(hex, 16, 32); err == nil {
				by[uint32(at)] = append(by[uint32(at)], fmt.Sprintf("%s x%d", op, c.names[k]))
			}
		}
		out := map[uint32]string{}
		for at, ops := range by {
			out[at] = strings.Join(ops, " ")
		}
		return out
	}
	ours, theirs := of(a.Code), of(a.Target)
	var unknown, free []uint32
	for at := range ours {
		if !known(at) {
			unknown = append(unknown, at)
		}
	}
	for at := range theirs {
		if ours[at] == "" {
			free = append(free, at)
		}
	}
	slices.Sort(unknown)
	slices.Sort(free)
	if len(unknown) == 0 {
		return nil
	}
	var out []map[uint32]uint32
	taken := map[uint32]bool{}
	now := map[uint32]uint32{}
	var give func(i int)
	give = func(i int) {
		if len(out) == mostNames {
			return
		}
		if i == len(unknown) {
			out = append(out, maps.Clone(now))
			return
		}
		for _, f := range free {
			if !taken[f] && theirs[f] == ours[unknown[i]] {
				taken[f], now[unknown[i]] = true, f
				give(i + 1)
				delete(taken, f)
				delete(now, unknown[i])
			}
		}
	}
	give(0)
	return out
}
