package x86fixture

// OMF location types of a 16-bit fixup.
const (
	OMFOffset16  = 1
	OMFSegment   = 2
	OMFPointer16 = 3
)

// Ref16 is one fixup of a 16-bit object. Symbol names an external; Segment instead names one of the module's own segments
// ("_DATA", "CONST", "_BSS", or "FAR" for its far data segment). Relative makes a self-relative fixup (a near call).
type Ref16 struct {
	Offset   int
	Loc      int
	Symbol   string
	Segment  string
	Relative bool
	// Group, when not "", makes the target the group of this name, as "mov ax,DGROUP" does.
	Group string
}

// Module16 is a 16-bit object as Microsoft C 7.0 writes one: the function's code segment NAME_TEXT, then _DATA, CONST and
// _BSS. Const holds the CONST segment's bytes and ConstRefs its fixups (a far variable's selector word); BSS is the size of
// _BSS. FarBSS, when not 0, adds NAME5_DATA of class FAR_DATA with that many uninitialised bytes, where C 7.0 puts a
// module's far statics.
type Module16 struct {
	Name      string
	Code      []byte
	Refs      []Ref16
	Const     []byte
	ConstRefs []Ref16
	BSS       int
	FarBSS    int
	// Based, when not "", adds an empty FAR_DATA segment of this name, as __based(__segname("NAME")) externs do; a Ref16
	// names it as "FAR". It does not go with FarBSS.
	Based string
}

// OMF16 writes the module.
func OMF16(m Module16) []byte {
	segNames := []string{m.Name + "_TEXT", "_DATA", "CONST", "_BSS"}
	classes := []string{"CODE", "DATA", "CONST", "BSS"}
	if m.FarBSS > 0 {
		segNames, classes = append(segNames, m.Name+"5_DATA"), append(classes, "FAR_DATA")
	} else if m.Based != "" {
		segNames, classes = append(segNames, m.Based), append(classes, "FAR_DATA")
	}
	lnames := []string{""}
	lname := func(s string) int { // an OMF name index counts from 1, and the first name written is the empty one
		for i, x := range lnames {
			if x == s {
				return i + 1
			}
		}
		lnames = append(lnames, s)
		return len(lnames)
	}
	var segdefs [][]byte
	lengths := []int{len(m.Code), 0, len(m.Const), m.BSS, m.FarBSS}
	for i, s := range segNames {
		n, c := lname(s), lname(classes[i])
		segdefs = append(segdefs, []byte{0x48, low8(lengths[i]), low8(lengths[i] >> 8), low8(n), low8(c), 1})
	}
	var externs []string
	ext := func(s string) int {
		for i, x := range externs {
			if x == s {
				return i + 1
			}
		}
		externs = append(externs, s)
		return len(externs)
	}
	for _, r := range append(append([]Ref16(nil), m.Refs...), m.ConstRefs...) {
		if r.Symbol != "" {
			ext(r.Symbol)
		}
	}
	segIndex := func(name string) int {
		if name == "FAR" {
			return 5
		}
		for i, s := range segNames {
			if s == name {
				return i + 1
			}
		}
		return 2
	}
	fixupp := func(refs []Ref16) []byte {
		var out []byte
		for _, r := range refs {
			loc := 0x8000 | r.Loc<<10 | r.Offset
			if !r.Relative {
				loc |= 0x4000
			}
			method, datum := 2, 0
			switch {
			case r.Group != "":
				method, datum = 1, 1
			case r.Symbol != "":
				datum = ext(r.Symbol)
			default:
				method, datum = 0, segIndex(r.Segment)
			}
			out = append(out, low8(loc>>8), low8(loc), low8(0x50|0x04|method), low8(datum))
		}
		return out
	}

	group := ""
	for _, r := range m.Refs {
		if r.Group != "" {
			group = r.Group
		}
	}
	groupName := 0
	if group != "" {
		groupName = lname(group)
	}
	var ln []byte
	for _, s := range lnames {
		ln = append(ln, OMFName(s)...)
	}
	out := OMFRecord(0x80, OMFName(m.Name))
	out = append(out, OMFRecord(0x96, ln)...)
	for _, d := range segdefs {
		out = append(out, OMFRecord(0x98, d)...)
	}
	if group != "" {
		out = append(out, OMFRecord(0x9A, []byte{low8(groupName), 0xff, 2})...)
	}
	if len(externs) > 0 {
		var e []byte
		for _, s := range externs {
			e = append(append(e, OMFName(s)...), 0)
		}
		out = append(out, OMFRecord(0x8C, e)...)
	}
	pub := append([]byte{0, 1}, OMFName("_"+m.Name)...)
	out = append(out, OMFRecord(0x90, append(pub, 0, 0, 0))...)
	out = append(out, OMFRecord(0xA0, append([]byte{1, 0, 0}, m.Code...))...)
	if len(m.Refs) > 0 {
		out = append(out, OMFRecord(0x9C, fixupp(m.Refs))...)
	}
	if len(m.Const) > 0 {
		out = append(out, OMFRecord(0xA0, append([]byte{3, 0, 0}, m.Const...))...)
		if len(m.ConstRefs) > 0 {
			out = append(out, OMFRecord(0x9C, fixupp(m.ConstRefs))...)
		}
	}
	return append(out, OMFRecord(0x8A, []byte{0})...)
}
