package permute

import (
	"math/bits"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/csrc"
)

// A compiler changes a bit-field with one instruction on memory where it loads, changes and stores a plain member, so the
// same flag can need either spelling. bitFields turns a plain member whose every use names some of its bits into
// bit-fields; flagWord goes back.

// bitUse is one use of a member that names bits of it.
type bitUse struct {
	at   **csrc.Expr // the expression to replace
	base *csrc.Expr  // the member's own expression
	mask uint32
	set  int // 1: the bits are set, 0: cleared, -1: read
}

func literalValue(e *csrc.Expr) (uint32, bool) {
	neg := false
	inv := false
	for e.Op == csrc.Unary && (e.Text == "-" || e.Text == "~") {
		if e.Text == "-" {
			neg = !neg
		} else {
			inv = !inv
		}
		e = e.Kids[0]
	}
	if e.Op != csrc.Number {
		return 0, false
	}
	n, err := strconv.ParseUint(strings.TrimRight(e.Text, "uUlL"), 0, 32)
	if err != nil {
		return 0, false
	}
	v := uint32(n)
	if neg {
		v = -v
	}
	if inv {
		v = ^v
	}
	return v, true
}

func typeBits(ty string) int {
	switch strings.TrimPrefix(ty, "unsigned ") {
	case "char":
		return 8
	case "short":
		return 16
	case "int":
		return 32
	}
	return 0
}

// run is where a mask of neighbouring bits starts and how many it has, or 0, 0.
func run(mask uint32) (from, width int) {
	from = bits.TrailingZeros32(mask)
	width = bits.OnesCount32(mask)
	if mask == 0 || mask>>from != 1<<width-1 {
		return 0, 0
	}
	return from, width
}

// bitUses lists the uses of a member, or false when one of them is not about single bits.
func (c *change) bitUses(tag, name string, size int) ([]bitUse, bool) {
	all := uint32(1)<<size - 1
	isMember := func(e *csrc.Expr) bool {
		return (e.Op == csrc.Arrow || e.Op == csrc.Dot) && e.Text == name && strings.TrimRight(c.typeOf(e.Kids[0]), "* ") == tag
	}
	var out []bitUse
	covered := map[*csrc.Expr]bool{}
	slots := c.allSlots()
	for _, s := range slots {
		e := *s.at
		if e.Op != csrc.Binary {
			continue
		}
		a, b := e.Kids[0], e.Kids[1]
		if e.Text == "&" && isMember(uncast(b)) {
			a, b = b, a
		}
		m := uncast(a)
		if !isMember(m) {
			continue
		}
		k, ok := literalValue(b)
		if !ok {
			continue
		}
		u := bitUse{at: s.at, base: m, set: -1}
		switch e.Text {
		case "&":
			u.mask = k & all
		case "|=":
			u.mask, u.set = k&all, 1
		case "&=":
			u.mask, u.set = ^k&all, 0
		default:
			continue
		}
		if _, w := run(u.mask); w == 0 {
			return nil, false
		}
		covered[m] = true
		out = append(out, u)
	}
	for _, s := range slots {
		if isMember(*s.at) && !covered[*s.at] {
			return nil, false
		}
	}
	return out, len(out) > 0
}

func bitFields(c *change) bool {
	type choice struct {
		it   *csrc.Item
		at   int
		uses []bitUse
	}
	var all []choice
	for _, it := range c.f.Items {
		if it.Kind != csrc.Struct || len(strings.Fields(it.Head)) < 2 {
			continue
		}
		for i, m := range it.Members {
			if size := typeBits(m.Type); size > 0 && m.Suffix == "" {
				if uses, ok := c.bitUses(strings.Fields(it.Head)[1], m.Name, size); ok {
					all = append(all, choice{it, i, uses})
				}
			}
		}
	}
	if len(all) == 0 {
		return false
	}
	w := all[c.r.Intn(len(all))]
	m := w.it.Members[w.at]
	masks := map[uint32]bool{}
	for _, u := range w.uses {
		for other := range masks {
			if other != u.mask && other&u.mask != 0 {
				return false // fields that overlap
			}
		}
		masks[u.mask] = true
	}
	var order []uint32
	for k := range masks {
		order = append(order, k)
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	ty := "unsigned " + strings.TrimPrefix(m.Type, "unsigned ")
	var fields []csrc.Var
	field := func(from, width int) {
		fields = append(fields, csrc.Var{Type: ty, Name: m.Name + "_" + strconv.Itoa(from), Suffix: " : " + strconv.Itoa(width)})
	}
	at := 0
	for _, k := range order {
		from, width := run(k)
		if from > at {
			field(at, from-at)
		}
		field(from, width)
		at = from + width
	}
	if size := typeBits(m.Type); at < size {
		field(at, size-at)
	}
	for _, u := range w.uses {
		from, width := run(u.mask)
		e := &csrc.Expr{Op: u.base.Op, Text: m.Name + "_" + strconv.Itoa(from), Kids: u.base.Kids}
		switch u.set {
		case 1:
			*u.at = csrc.Bin("=", e, csrc.Num(strconv.FormatUint(1<<width-1, 10)))
		case 0:
			*u.at = csrc.Bin("=", e, csrc.Num("0"))
		default:
			*u.at = e
		}
	}
	members := append([]csrc.Var(nil), w.it.Members[:w.at]...)
	w.it.Members = append(append(members, fields...), w.it.Members[w.at+1:]...)
	return true
}

// flagWord turns bit-fields that fill a plain type back into one member.
func flagWord(c *change) bool {
	type group struct {
		it       *csrc.Item
		from, to int
	}
	base := func(v csrc.Var) string {
		if i := strings.LastIndexByte(v.Name, '_'); i > 0 && strings.HasPrefix(v.Suffix, " : ") {
			return v.Name[:i]
		}
		return ""
	}
	var gs []group
	for _, it := range c.f.Items {
		for i := 0; i < len(it.Members); {
			n := base(it.Members[i])
			j := i + 1
			for n != "" && j < len(it.Members) && base(it.Members[j]) == n {
				j++
			}
			if n != "" {
				gs = append(gs, group{it, i, j})
			}
			i = j
		}
	}
	if len(gs) == 0 {
		return false
	}
	g := gs[c.r.Intn(len(gs))]
	ty, name := g.it.Members[g.from].Type, base(g.it.Members[g.from])
	masks := map[string]uint32{}
	for _, m := range g.it.Members[g.from:g.to] {
		from, err1 := strconv.Atoi(m.Name[len(name)+1:])
		width, err2 := strconv.Atoi(strings.TrimPrefix(m.Suffix, " : "))
		if err1 != nil || err2 != nil || from+width > typeBits(ty) {
			return false
		}
		masks[m.Name] = (1<<width - 1) << from
	}
	hex := func(v uint32) *csrc.Expr { return csrc.Num("0x" + strconv.FormatUint(uint64(v), 16)) }
	whole := func(e *csrc.Expr) *csrc.Expr { return &csrc.Expr{Op: e.Op, Text: name, Kids: e.Kids} }
	for _, s := range c.allSlots() {
		e := *s.at
		if e.Op == csrc.Binary && e.Text == "=" && masks[e.Kids[0].Text] != 0 {
			k, ok := literalValue(e.Kids[1])
			mask := masks[e.Kids[0].Text]
			_, width := run(mask)
			switch {
			case ok && k == 0:
				*s.at = csrc.Bin("&=", whole(e.Kids[0]), csrc.Un("~", hex(mask)))
			case ok && k == 1<<width-1:
				*s.at = csrc.Bin("|=", whole(e.Kids[0]), hex(mask))
			default:
				return false
			}
		}
	}
	for _, s := range c.allSlots() {
		if e := *s.at; (e.Op == csrc.Arrow || e.Op == csrc.Dot) && masks[e.Text] != 0 {
			if s.stored {
				return false
			}
			*s.at = csrc.Bin("&", whole(e), hex(masks[e.Text]))
		}
	}
	members := append([]csrc.Var(nil), g.it.Members[:g.from]...)
	g.it.Members = append(append(members, csrc.Var{Type: ty, Name: name}), g.it.Members[g.to:]...)
	return true
}
