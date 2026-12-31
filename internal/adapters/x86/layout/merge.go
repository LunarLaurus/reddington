package layout

import (
	"fmt"
	"sort"
	"strings"
)

// Observation is what one function of a class says about the object.
type Observation struct {
	// Function names the function for reports: its method name, or its address when it has no name.
	Function string
	// Property is the member name the function's own name suggests (GetFoo reads the member Foo), or "". The merged
	// layout uses it only as a guess, and only where every function that names the field agrees.
	Property string
	// Hint is the C++ type the function's own signature gives the one member it touches: the type a getter returns or a
	// setter takes. HintWidth is its size in bytes; the hint counts only for an access of that width.
	Hint      string
	HintWidth int
	// Accesses are the accesses the scan found.
	Accesses []Access
}

// Field is one member of the merged layout.
type Field struct {
	// Offset and Width are the member's place and size in bytes.
	Offset uint32
	Width  int
	// Type is the C++ type the accesses give, such as "int", "unsigned char" or "float".
	Type string
	// Bits are the masks tested or changed inside the member, from its own byte or from a narrower access to one of its
	// bytes (already shifted to the member's bit positions).
	Bits []uint32
	// Name is the guessed member name, or "" when the member is unknown and is named by its offset.
	Name string
	// NameFrom is the function the name was taken from.
	NameFrom string
	// TypeFrom is the function whose signature gave Type, or "" when the type comes from the instructions alone.
	TypeFrom string
	// Readers and Writers are the functions that read and write the member, sorted.
	Readers, Writers []string
}

// Conflict is a place where the accesses of the functions cannot all be right about one member.
type Conflict struct {
	// Offset is where the disagreement starts.
	Offset uint32
	// Kind is "width" (two sizes at one offset), "overlap" (an access across or inside another), "sign" (movsx and
	// movzx of the same member) or "type" (the member loaded as a float by one function and as an integer by another).
	Kind string
	// Detail says which accesses and which functions.
	Detail string
}

// Layout is the merged layout of one class.
type Layout struct {
	// Fields are the members every function agrees on, by offset, without overlap.
	Fields []Field
	// Conflicts are what was left out of Fields, and why.
	Conflicts []Conflict
	// Addresses are the offsets whose address a function took: a sub-object or an array starts there.
	Addresses []uint32
	// Indexed are the offsets a function indexed from: an array or a table.
	Indexed []uint32
	// FirstWordPointer is true when a function read the first word and called through it (a vtable pointer).
	FirstWordPointer bool
}

// group is the accesses at one offset and width.
type group struct {
	off    uint32
	width  int
	reads  map[string]bool
	writes map[string]bool
	signed map[string]bool
	unsign map[string]bool
	float  map[string]bool
	fpuInt map[string]bool
	masks  map[uint32]bool
	plain  bool // some access that is not a masked one
	// hints are the types the signatures of the group's getters and setters give, each with a function that gives it.
	hints map[string]string
}

func (g *group) end() uint32 { return g.off + uint32(g.width) } //nolint:gosec // G115: a small width

type key struct {
	off   uint32
	width int
}

func newGroup(k key) *group {
	return &group{off: k.off, width: k.width, reads: map[string]bool{}, writes: map[string]bool{},
		signed: map[string]bool{}, unsign: map[string]bool{}, float: map[string]bool{}, fpuInt: map[string]bool{},
		masks: map[uint32]bool{}, hints: map[string]string{}}
}

func names(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func first(m map[string]bool) string {
	n := names(m)
	if len(n) == 0 {
		return ""
	}
	return n[0]
}

// Merge puts the observations of a class's functions into one layout.
func Merge(obs []Observation) Layout {
	var out Layout
	groups := map[key]*group{}
	addresses, indexed := map[uint32]bool{}, map[uint32]bool{}
	hints := map[key]map[string]string{} // member -> property -> function
	for _, o := range obs {
		for _, a := range o.Accesses {
			switch {
			case a.Address:
				addresses[a.Offset] = true
				continue
			case a.Indexed:
				indexed[a.Offset] = true
				continue
			case a.Width == 0:
				continue
			}
			k := key{a.Offset, a.Width}
			g := groups[k]
			if g == nil {
				g = newGroup(k)
				groups[k] = g
			}
			if a.Read {
				g.reads[o.Function] = true
			}
			if a.Write {
				g.writes[o.Function] = true
			}
			switch a.Sign {
			case "signed":
				g.signed[o.Function] = true
			case "unsigned":
				g.unsign[o.Function] = true
			}
			if a.Float != "" {
				g.float[a.Float+" "+o.Function] = true
			}
			if a.FPUInt {
				g.fpuInt[o.Function] = true
			}
			if a.HasMask {
				g.masks[a.Mask] = true
			} else {
				g.plain = true
			}
			if o.Hint != "" && o.HintWidth == a.Width && !a.HasMask && onlyField(o.Accesses, a) {
				g.hints[o.Hint] = o.Function
			}
			if o.Property != "" && len(o.Accesses) > 0 && onlyField(o.Accesses, a) {
				if hints[k] == nil {
					hints[k] = map[string]string{}
				}
				hints[k][o.Property] = o.Function
			}
		}
	}
	out.Addresses, out.Indexed = sortedKeys(addresses), sortedKeys(indexed)
	list := make([]*group, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	// Wider first, then by offset, so that a narrow access is judged against the member that holds it.
	sort.Slice(list, func(i, j int) bool {
		if list[i].width != list[j].width {
			return list[i].width > list[j].width
		}
		return list[i].off < list[j].off
	})
	var kept []*group
	extraBits := map[key][]uint32{}
	dropped := map[*group]bool{}
	for _, g := range list {
		verdict := judge(g, kept, &out, extraBits, dropped)
		if verdict {
			kept = append(kept, g)
		}
	}
	for _, g := range kept {
		if dropped[g] {
			continue
		}
		f := Field{Offset: g.off, Width: g.width, Readers: names(g.reads), Writers: names(g.writes)}
		f.Type = typeOf(g, &out)
		if len(g.hints) == 1 {
			for typ, fn := range g.hints {
				f.Type, f.TypeFrom = typ, fn
			}
		}
		for m := range g.masks {
			f.Bits = append(f.Bits, m)
		}
		f.Bits = append(f.Bits, extraBits[key{g.off, g.width}]...)
		sort.Slice(f.Bits, func(i, j int) bool { return f.Bits[i] < f.Bits[j] })
		f.Bits = dedupe(f.Bits)
		if h := hints[key{g.off, g.width}]; len(h) == 1 {
			for prop, fn := range h {
				f.Name, f.NameFrom = prop, fn
			}
		}
		out.Fields = append(out.Fields, f)
	}
	sort.Slice(out.Fields, func(i, j int) bool { return out.Fields[i].Offset < out.Fields[j].Offset })
	sort.Slice(out.Conflicts, func(i, j int) bool {
		if out.Conflicts[i].Offset != out.Conflicts[j].Offset {
			return out.Conflicts[i].Offset < out.Conflicts[j].Offset
		}
		return out.Conflicts[i].Detail < out.Conflicts[j].Detail
	})
	return out
}

func dedupe(v []uint32) []uint32 {
	var out []uint32
	for i, x := range v {
		if i == 0 || x != v[i-1] {
			out = append(out, x)
		}
	}
	return out
}

// onlyField reports whether a is the only access of its function to a member (a getter or a setter).
func onlyField(all []Access, a Access) bool {
	n := 0
	for _, b := range all {
		if !b.Address && !b.Indexed && b.Width != 0 {
			n++
		}
	}
	return n == 1 && !a.Address
}

// judge decides what to do with g given the wider groups already kept. It returns true when g becomes a member.
func judge(g *group, kept []*group, out *Layout, extraBits map[key][]uint32, dropped map[*group]bool) bool {
	for _, f := range kept {
		if dropped[f] {
			continue
		}
		switch {
		case g.off >= f.off && g.end() <= f.end():
			if onlyMasked(g) {
				// A bit test of one byte of the member: a bit of the member, not another member.
				extraBits[key{f.off, f.width}] = append(extraBits[key{f.off, f.width}], shiftedMasks(g, g.off-f.off)...)
				return false
			}
			if copiesFloat(f, g) {
				return false // a double copied through integer registers
			}
			kind := "overlap"
			if g.off == f.off {
				kind = "width"
			}
			out.Conflicts = append(out.Conflicts, Conflict{Offset: f.off, Kind: kind, Detail: fmt.Sprintf(
				"%d bytes at +%#x (%s) lie inside %d bytes at +%#x (%s)",
				g.width, g.off, who(g), f.width, f.off, who(f))})
			dropped[f] = true
			return false
		case g.off < f.end() && f.off < g.end():
			out.Conflicts = append(out.Conflicts, Conflict{Offset: min(f.off, g.off), Kind: "overlap",
				Detail: fmt.Sprintf("%d bytes at +%#x (%s) cross %d bytes at +%#x (%s)",
					g.width, g.off, who(g), f.width, f.off, who(f))})
			dropped[f] = true
			return false
		}
	}
	return true
}

func onlyMasked(g *group) bool { return !g.plain && len(g.masks) > 0 }

func shiftedMasks(g *group, byteShift uint32) []uint32 {
	var out []uint32
	for m := range g.masks {
		out = append(out, m<<(8*byteShift))
	}
	return out
}

// copiesFloat reports whether g is one 4-byte half of a double (or a long double) that other functions moved through
// integer registers: a plain mov with no sign and no floating or integer FPU load.
func copiesFloat(f, g *group) bool {
	return f.width >= 8 && floatKindOf(f) != "" && g.width == 4 && g.plain && len(g.float) == 0 && len(g.fpuInt) == 0 &&
		len(g.signed) == 0 && len(g.unsign) == 0 && (g.off-f.off)%4 == 0
}

// who names a few of the functions that touched a group.
func who(g *group) string {
	all := map[string]bool{}
	for _, m := range []map[string]bool{g.reads, g.writes} {
		for k := range m {
			all[k] = true
		}
	}
	n := names(all)
	if len(n) > 3 {
		n = append(n[:3], fmt.Sprintf("and %d more", len(all)-3))
	}
	return strings.Join(n, ", ")
}

// typeOf gives the C++ type of a member and records the conflicts of sign and type.
func typeOf(g *group, out *Layout) string {
	signed, unsigned := len(g.signed) > 0, len(g.unsign) > 0
	floatKind := floatKindOf(g)
	if signed && unsigned {
		out.Conflicts = append(out.Conflicts, Conflict{Offset: g.off, Kind: "sign", Detail: fmt.Sprintf(
			"+%#x read as signed by %s and as unsigned by %s", g.off, first(g.signed), first(g.unsign))})
		unsigned = false
	}
	if floatKind != "" && len(g.fpuInt) > 0 {
		out.Conflicts = append(out.Conflicts, Conflict{Offset: g.off, Kind: "type", Detail: fmt.Sprintf(
			"+%#x loaded as %s and as an integer by %s", g.off, floatKind, first(g.fpuInt))})
		floatKind = ""
	}
	switch g.width {
	case 1:
		if unsigned {
			return "unsigned char"
		}
		return "char"
	case 2:
		if unsigned {
			return "unsigned short"
		}
		return "short"
	case 4:
		switch {
		case floatKind == "float":
			return "float"
		case unsigned:
			return "unsigned int"
		}
		return "int"
	case 8:
		if floatKind == "double" {
			return "double"
		}
		return "__int64"
	case 10:
		return "long double"
	}
	return "int"
}

// floatKindOf is the floating type the loads and stores of g name, or "" when none or when they disagree.
func floatKindOf(g *group) string {
	kind := ""
	for k := range g.float {
		t, _, _ := strings.Cut(k, " ")
		if t == "long" {
			t = "long double"
		}
		if kind != "" && kind != t {
			return ""
		}
		kind = t
	}
	return kind
}
