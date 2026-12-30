package relink

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/object"
)

var (
	claimLine = regexp.MustCompile(`(?m)^\s*//\s*0x([0-9a-fA-F]{6,8})\s+(\w[\w-]*)(.*)$`)
	claimSize = regexp.MustCompile(`\bsize=(0x[0-9a-fA-F]+|\d+)`)
)

// claim is one function a source says it matches.
type claim struct {
	at   uint32
	size int // 0 when the line gives none
}

func claims(text string) []claim {
	var out []claim
	for _, m := range claimLine.FindAllStringSubmatch(strings.ReplaceAll(text, "\r", ""), -1) {
		if m[2] != "MATCH" {
			continue
		}
		at, err := strconv.ParseUint(m[1], 16, 32)
		if err != nil {
			continue
		}
		c := claim{at: uint32(at)}
		if s := claimSize.FindStringSubmatch(m[3]); s != nil {
			n, err := strconv.ParseUint(s[1], 0, 31)
			if err != nil {
				continue
			}
			c.size = int(n)
		}
		out = append(out, c)
	}
	return out
}

// The ways a piece's address field names its target.
const (
	toName = iota // a name, resolved by the link
	toSelf        // the piece itself
	toText        // a place in the file's own code, resolved to a function once all are placed
)

type reference struct {
	at       int // offset in the piece
	relative bool
	kind     int
	name     string
	textOff  uint32 // toText: offset in the object's code
	textAt   uint32 // toText: the address the original holds
}

// piece is a range of the image that one object fills: cut out of the original, or an item of a source file.
type piece struct {
	kind       string
	start, end uint32
	src        *source
	data       []byte // nil for bss
	fix        []reference
	label      string
	rel        []uint32 // cut pieces: the absolute addresses inside
	publics    []public
}

func (p *piece) publish(name string, off uint32) {
	for i := range p.publics {
		if p.publics[i].name == name {
			p.publics[i].off = off
			return
		}
	}
	p.publics = append(p.publics, public{name, off})
}

func (p *piece) base() string { return fmt.Sprintf("_at_%08x", p.start) }

type unproven struct{ address, at uint32 }

type note struct {
	address uint32
	name    string
	at      uint32
}

// source is one compiled source file: which functions it claims, and where every part of it stands in the image.
type source struct {
	name     string
	file     string // the base name, for the object's header
	claims   []claim
	items    []*piece
	at       map[string]uint32 // function name in the object to its address
	order    []string          // the names of at, in the order they were placed
	unproven map[string]unproven
	notes    []note

	obj   *object.Object
	text  int // index of _TEXT, or -1
	funcs []object.Function
	start []object.Function
}

// refusal is a source file that does not do what its MATCH line says.
type refusal struct{ text string }

func (r refusal) Error() string { return r.text }

func refuse(format string, args ...any) error { return refusal{fmt.Sprintf(format, args...)} }

func (s *source) read(o *object.Object) error {
	s.obj, s.text = o, -1
	for i, seg := range o.Segments {
		if seg.Name == "_TEXT" && !seg.Communal {
			s.text = i
			break
		}
	}
	funcs, err := o.Functions()
	if err != nil {
		return refuse("%s: %v", s.name, err)
	}
	starts, err := o.Startups()
	if err != nil {
		return refuse("%s: %v", s.name, err)
	}
	for _, f := range funcs {
		if f.Segment == s.text {
			s.funcs = append(s.funcs, f)
		}
	}
	for _, f := range starts {
		if f.Segment == s.text {
			s.start = append(s.start, f)
		}
	}
	s.at, s.unproven = map[string]uint32{}, map[string]unproven{}
	return nil
}

// data is n bytes of a segment from off; bytes the object does not supply are zeros.
func (s *source) data(seg int, off uint32, n int) []byte {
	out := make([]byte, n)
	if d := s.obj.Segments[seg].Data; int(off) < len(d) {
		copy(out, d[off:])
	}
	return out
}

func (s *source) masked(seg int, off int) bool {
	m := s.obj.Segments[seg].Mask
	return off < len(m) && m[off]
}

type innerCall struct {
	at   int
	name string
}

// differ is the first difference between n compiled bytes and the image at an address, or -1. A call inside the file that
// the compiler already filled in may lead elsewhere in the image when the other function stands elsewhere; it becomes a
// reference by name.
func (s *source) differ(seg int, off uint32, n int, t *Target, at uint32) (int, []innerCall) {
	mine, orig := s.data(seg, off, n), t.read(at, n)
	var inner []innerCall
	for i := 0; i < n; {
		if s.masked(seg, int(off)+i) || mine[i] == orig[i] {
			i++
			continue
		}
		found := false
		for k := max(0, i-3); k <= i && !found; k++ { // inside the operand of a call or jump?
			if k == 0 || (mine[k-1] != 0xe8 && mine[k-1] != 0xe9) || k+4 > n {
				continue
			}
			to := int64(off) + int64(k) + 4 + int64(int32(binary.LittleEndian.Uint32(mine[k:]))) //nolint:gosec // G115: signed operand
			for _, f := range s.funcs {
				if int64(f.Offset) == to {
					inner = append(inner, innerCall{k, f.Name})
					i, found = k+4, true
					break
				}
			}
		}
		if !found {
			return i, nil
		}
	}
	return -1, inner
}

func (s *source) kindOf(seg int) (string, error) {
	g := s.obj.Segments[seg]
	for _, k := range kinds {
		if (g.Communal && strings.EqualFold(g.Class, k.class)) || (!g.Communal && g.Name == k.segment) {
			return k.name, nil
		}
	}
	return "", refuse("%s: segment %s is not known to this command", s.name, g.Name)
}

// target says what one fixup of the object points at: a segment of the object itself, or a name.
func (s *source) target(f object.Fixup, communal map[string]int) (seg int, name string, err error) {
	switch {
	case f.Symbol != "":
		if i, ok := communal[f.Symbol]; ok {
			return i, f.Symbol, nil
		}
		return -1, f.Symbol, nil
	case f.TargetSegment > 0:
		return f.TargetSegment - 1, "", nil
	}
	return 0, "", refuse("%s: a kind of address that this command does not know", s.name)
}

func addend(g *object.Segment, f object.Fixup) uint32 {
	var b [4]byte
	if int(f.Offset) < len(g.Data) {
		copy(b[:], g.Data[f.Offset:])
	}
	return binary.LittleEndian.Uint32(b[:]) + f.Displacement
}

// place finds every MATCH function at its address, then all data these functions point to.
func (s *source) place(t *Target, c Config) error {
	communal := map[string]int{}
	for i, g := range s.obj.Segments {
		if g.Communal {
			communal[g.Name] = i
		}
	}
	cuts := make([][]uint32, len(s.obj.Segments))
	for i := range cuts {
		cuts[i] = []uint32{0}
	}
	for _, g := range s.obj.Segments {
		for _, f := range g.Fixups {
			if f.Symbol == "" && f.TargetSegment > 0 {
				cuts[f.TargetSegment-1] = append(cuts[f.TargetSegment-1], addend(g, f))
			} else if i, ok := communal[f.Symbol]; ok && addend(g, f) != 0 {
				// A place inside a virtual segment, which the object reader gives by the segment's name. The linker's
				// piece starts there: a table's type words before it are not part of what is pointed at.
				cuts[i] = append(cuts[i], addend(g, f))
			}
		}
	}
	for _, p := range s.obj.Publics {
		cuts[p.Segment] = append(cuts[p.Segment], p.Offset)
	}
	for i := range cuts {
		slices.Sort(cuts[i])
		cuts[i] = slices.Compact(cuts[i])
	}
	// cutBefore is the last cut at or before off, and the number of cuts that are not after it.
	cutBefore := func(seg int, off uint32) (uint32, int) {
		k, found := slices.BinarySearch(cuts[seg], off)
		if found {
			k++
		}
		return cuts[seg][max(0, k-1)], k
	}

	type job struct {
		seg   int
		off   uint32
		n     int
		at    uint32
		label string
	}
	var todo []job
	free := slices.Concat(s.funcs, s.start)
	taken := map[string]bool{}
	codeLen := 0
	if s.text >= 0 {
		codeLen = len(s.obj.Segments[s.text].Data)
	}
	for _, cl := range s.claims {
		if !c.Areas["code"].has(cl.at) {
			return refuse("%s: 0x%08x is not an address of program code", s.name, cl.at)
		}
		var hits []job
		named := -1
		for _, f := range free {
			n := cl.size
			if n == 0 {
				n = len(f.Bytes)
			}
			if taken[f.Name] || int(f.Offset)+n > codeLen {
				continue
			}
			if d, _ := s.differ(s.text, f.Offset, n, t, cl.at); d >= 0 {
				continue
			}
			if named < 0 && strings.Contains(f.Name, fmt.Sprintf("%08x", cl.at)) {
				named = len(hits)
			}
			hits = append(hits, job{s.text, f.Offset, n, cl.at, f.Name})
		}
		if len(hits) == 0 {
			return refuse("%s does not give the bytes at 0x%08x. Do: compare that function alone, or write OPEN in place of MATCH",
				s.name, cl.at)
		}
		h := hits[max(0, named)]
		taken[h.label] = true
		s.at[h.label] = cl.at
		s.order = append(s.order, h.label)
		todo = append(todo, h)
	}
	seen := map[[2]uint32]uint32{}
	for len(todo) > 0 {
		j := todo[0]
		todo = todo[1:]
		key := [2]uint32{uint32(j.seg), j.off} //nolint:gosec // G115: a segment index
		if was, ok := seen[key]; ok {
			if was != j.at {
				return refuse("%s: one piece of its %s is needed at 0x%08x and at 0x%08x", s.name, s.obj.Segments[j.seg].Name,
					was, j.at)
			}
			continue
		}
		seen[key] = j.at
		kind, err := s.kindOf(j.seg)
		if err != nil {
			return err
		}
		g := s.obj.Segments[j.seg]
		var data []byte
		var fix []reference
		if kind != "bss" {
			data = s.data(j.seg, j.off, j.n)
			bad, inner := s.differ(j.seg, j.off, j.n, t, j.at)
			for _, in := range inner {
				fix = append(fix, reference{at: in.at, relative: true, kind: toName, name: in.name})
				clear(data[in.at : in.at+4])
			}
			if bad >= 0 {
				what := "text or data"
				if kind == "code" {
					what = "code"
				}
				return refuse("%s: the %s it uses at 0x%08x differs from the exe at byte %d", s.name, what, j.at, bad)
			}
			for _, f := range g.Fixups {
				if f.Offset < j.off || int(f.Offset) >= int(j.off)+j.n {
					continue
				}
				x := int(f.Offset - j.off)
				if f.Width != 4 || f.Kind != object.FixupOffset || x+4 > j.n {
					return refuse("%s: a kind of address that this command does not know, at 0x%08x", s.name, j.at+uint32(x)) //nolint:gosec // G115
				}
				tseg, name, err := s.target(f, communal)
				if err != nil {
					return err
				}
				add := addend(g, f)
				v := t.u32(j.at + uint32(x)) //nolint:gosec // G115: inside the piece
				if f.Relative {
					v += j.at + uint32(x) + 4 //nolint:gosec // G115: inside the piece
				}
				if tseg < 0 {
					fix = append(fix, reference{at: x, relative: f.Relative, kind: toName, name: name})
					if _, ok := s.unproven[name]; !ok {
						s.unproven[name] = unproven{v - add, j.at}
					}
					continue
				}
				// Its own data or code: the image says where that stands; the bytes there are compared next.
				toff, tat := uint32(0), v-add
				if name == "" || add != 0 {
					toff, _ = cutBefore(tseg, add)
					tat = v - (add - toff)
				}
				binary.LittleEndian.PutUint32(data[x:], add-toff)
				if tseg == j.seg && j.off <= toff && int(toff) < int(j.off)+j.n {
					fix = append(fix, reference{at: x, relative: f.Relative, kind: toSelf})
					binary.LittleEndian.PutUint32(data[x:], add-j.off)
					continue
				}
				if tseg == s.text {
					fix = append(fix, reference{at: x, relative: f.Relative, kind: toText, textOff: toff, textAt: tat})
					continue
				}
				fix = append(fix, reference{at: x, relative: f.Relative, kind: toName, name: fmt.Sprintf("_at_%08x", tat)})
				if areaOf(c, tat) == "" {
					return refuse("%s: its data would stand at 0x%08x, outside the exe", s.name, tat)
				}
				tg := s.obj.Segments[tseg]
				_, k := cutBefore(tseg, toff)
				end := 0
				if k < len(cuts[tseg]) {
					end = int(cuts[tseg][k])
				} else {
					end = int(tg.Length)
					if end == 0 {
						end = len(tg.Data)
					}
					end = int(toff) + withoutFilling(s.data(tseg, toff, max(0, end-int(toff))), end, t.read(tat, max(0, end-int(toff))))
				}
				todo = append(todo, job{tseg, toff, max(0, end-int(toff)), tat, ""})
			}
		}
		if j.n > 0 {
			s.items = append(s.items, &piece{kind: kind, start: j.at, end: j.at + uint32(j.n), src: s, data: data, fix: fix, label: j.label}) //nolint:gosec // G115
		}
	}
	return s.ownAddresses()
}

// ownAddresses turns a use of the file's own code as an address into the function it names: the start of a function, or
// a place inside one, as an exception table names its handler.
func (s *source) ownAddresses() error {
	for _, p := range s.items {
		for i := range p.fix {
			r := &p.fix[i]
			if r.kind != toText {
				continue
			}
			k := slices.IndexFunc(s.funcs, func(f object.Function) bool {
				return f.Offset <= r.textOff && int(r.textOff) < int(f.Offset)+len(f.Bytes)
			})
			if k < 0 {
				return refuse("%s: an address inside its code that is in no function", s.name)
			}
			f := s.funcs[k]
			into := r.textOff - f.Offset
			if into != 0 {
				binary.LittleEndian.PutUint32(p.data[r.at:], binary.LittleEndian.Uint32(p.data[r.at:])+into)
			}
			r.kind, r.name = toName, f.Name
			if _, ok := s.unproven[f.Name]; !ok {
				s.unproven[f.Name] = unproven{r.textAt - into, p.start}
			}
		}
	}
	return nil
}

// withoutFilling is the length of the last piece of a segment. Behind the last text literal of a file the compiler fills
// up to a multiple of 4 with zeros; where the image has the next text there, those zeros are no part of the data.
func withoutFilling(ours []byte, end int, theirs []byte) int {
	text := bytes.TrimRight(ours, "\x00")
	n := len(ours)
	if end%4 != 0 || len(text) == 0 || n-len(text) < 2 || n-len(text) > 4 {
		return n
	}
	for _, c := range text {
		if (c < 32 || c >= 127) && c != '\t' && c != '\r' && c != '\n' {
			return n
		}
	}
	first := n
	for i := range n {
		if ours[i] != theirs[i] {
			first = i
			break
		}
	}
	if first > len(text) {
		return first
	}
	return n
}
