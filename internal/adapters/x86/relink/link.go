package relink

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

var (
	ownName     = regexp.MustCompile(`^_at_([0-9a-f]{8})$`)
	addressName = regexp.MustCompile(`(?:^|[^0-9a-zA-Z])[A-Za-z]{1,6}_(00[0-9a-f]{6})(?:[^0-9a-f]|$)`)
)

// areaOf is the kind of the area that holds an address, or "".
func areaOf(c Config, a uint32) string {
	for _, k := range kinds {
		if c.Areas[k.name].has(a) {
			return k.name
		}
	}
	return ""
}

type named struct {
	address uint32
	name    string
}

// layout is the image as a row of pieces: the source items at their addresses, the original bytes between them.
type layout struct {
	cfg     Config
	t       *Target
	sources []*source
	given   map[string]uint32 // the project's and the library's names
	byName  map[string]uint32 // functions the sources claim
	lib     []named           // with the library: names outside every area, by address
	inside  []named           // with the library: names the library needs from the program
	pieces  map[string][]*piece
	names   map[string]uint32 // link name to address
	addr    map[string]uint32 // names taken from the library
	twice   []string
}

func newLayout(c Config, t *Target, sources []*source, given map[string]uint32, library map[string]uint32) (*layout, error) {
	l := &layout{cfg: c, t: t, sources: sources, given: given, byName: map[string]uint32{}, pieces: map[string][]*piece{},
		names: map[string]uint32{}, addr: map[string]uint32{}}
	for _, s := range sources {
		for _, n := range s.order {
			if _, ok := l.byName[n]; !ok {
				l.byName[n] = s.at[n]
			}
		}
	}
	for n, a := range library {
		if areaOf(c, a) == "" {
			l.lib = append(l.lib, named{a, n})
		} else {
			l.inside = append(l.inside, named{a, n})
		}
	}
	order := func(a, b named) int {
		return cmp.Or(cmp.Compare(a.address, b.address), strings.Compare(a.name, b.name))
	}
	slices.SortFunc(l.lib, order)
	slices.SortFunc(l.inside, order)
	return l, l.layOut()
}

func (l *layout) layOut() error {
	items := map[string][]*piece{}
	bySize := slices.Clone(l.sources) // the file with more functions goes first
	slices.SortStableFunc(bySize, func(a, b *source) int { return len(b.at) - len(a.at) })
	for _, s := range bySize {
		own := slices.Clone(s.items)
		slices.SortStableFunc(own, func(a, b *piece) int {
			return cmp.Compare(btoi(a.kind != "code"), btoi(b.kind != "code"))
		})
		for _, p := range own {
			row := items[p.kind]
			k, _ := slices.BinarySearchFunc(row, p.start, func(q *piece, a uint32) int { return cmp.Compare(q.start, a) })
			var near *piece
			for _, q := range row[max(0, k-1):min(len(row), k+1)] {
				if q.start < p.end && p.start < q.end {
					near = q
					break
				}
			}
			switch {
			case near != nil && p.label != "":
				if near.start != p.start || near.end != p.end {
					return fmt.Errorf("the code at 0x%08x in %s overlaps the code at 0x%08x in %s: check the addresses and size= in "+
						"the MATCH lines", p.start, s.name, near.start, near.src.name)
				}
				l.twice = append(l.twice, fmt.Sprintf("%s: 0x%08x is also in %s, which was linked; delete one of them", s.name,
					p.start, near.src.name))
			case near == nil: // shared text and data: one copy is enough, both were compared
				items[p.kind] = slices.Insert(row, k, p)
			}
		}
	}
	for _, kind := range kinds {
		span := l.cfg.Areas[kind.name]
		var row []*piece
		at := span.Start
		for _, p := range items[kind.name] {
			if p.start > at {
				c, err := l.cut(kind.name, at, p.start)
				if err != nil {
					return err
				}
				row = append(row, c)
			}
			if p.end > span.End {
				return fmt.Errorf("%s: an item of kind %s runs over the end of its area, 0x%08x", p.src.name, kind.name, span.End)
			}
			row = append(row, p)
			at = p.end
		}
		if span.End > at {
			c, err := l.cut(kind.name, at, span.End)
			if err != nil {
				return err
			}
			row = append(row, c)
		}
		l.pieces[kind.name] = row
	}
	// The original's own addresses first, then what the sources name.
	for _, kind := range kinds {
		for _, p := range l.pieces[kind.name] {
			if p.src != nil {
				continue
			}
			for _, r := range p.rel {
				v := l.t.u32(r)
				sym, base, err := l.atAddress(v)
				if err != nil {
					return err
				}
				p.fix = append(p.fix, reference{at: int(r - p.start), kind: toName, name: sym})
				binary.LittleEndian.PutUint32(p.data[r-p.start:], v-base)
			}
		}
	}
	for _, kind := range kinds {
		for _, p := range l.pieces[kind.name] {
			if p.src == nil {
				continue
			}
			for i := range p.fix {
				if p.fix[i].kind != toName {
					continue
				}
				n, err := l.symbol(p.src, p.fix[i].name)
				if err != nil {
					return err
				}
				p.fix[i].name = n
			}
		}
	}
	return nil
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// cut is a piece of the original. Its absolute addresses become fixups (.reloc lists them all). Its relative calls stay
// as they are: the pieces do not move.
func (l *layout) cut(kind string, lo, hi uint32) (*piece, error) {
	p := &piece{kind: kind, start: lo, end: hi, rel: l.t.relocsIn(lo, hi)}
	if kind != "bss" {
		p.data = l.t.read(lo, int(hi-lo))
	}
	if n := len(p.rel); n > 0 && (p.data == nil || p.rel[n-1]+4 > hi) {
		return nil, fmt.Errorf("0x%08x: the end of an original piece lies inside an address", hi)
	}
	return p, nil
}

func (l *layout) pieceOf(a uint32) *piece {
	kind := areaOf(l.cfg, a)
	if kind == "" && a == l.cfg.Areas["bss"].End { // the first byte behind the memory counts too
		kind = "bss"
	}
	row := l.pieces[kind]
	k, found := slices.BinarySearchFunc(row, a, func(q *piece, a uint32) int { return cmp.Compare(q.start, a) })
	if found {
		return row[k]
	}
	if k == 0 {
		return nil
	}
	return row[k-1]
}

// atAddress is the name, and the address of that name, that reaches an address.
func (l *layout) atAddress(a uint32) (string, uint32, error) {
	if n, ok := l.t.thunk[a]; ok {
		return n, a, nil
	}
	if p := l.pieceOf(a); p != nil {
		p.publish(p.base(), 0)
		l.addr[p.base()] = p.start
		return p.base(), p.start, nil
	}
	k, _ := slices.BinarySearchFunc(l.lib, a, func(n named, a uint32) int { return cmp.Compare(n.address, a) })
	for k < len(l.lib) && l.lib[k].address == a {
		k++
	}
	if k == 0 {
		return "", 0, fmt.Errorf("the original uses address 0x%08x, which no piece holds", a)
	}
	l.addr[l.lib[k-1].name] = l.lib[k-1].address
	return l.lib[k-1].name, l.lib[k-1].address, nil
}

// symbol is the link name for a name a source uses, defined at the address that the NAME stands for (not read from the
// original).
func (l *layout) symbol(s *source, name string) (string, error) {
	var a uint32
	known := false
	for _, rx := range []*regexp.Regexp{ownName, addressName} {
		if m := rx.FindStringSubmatch(name); m != nil {
			v := hex32(m[1])
			if _, thunk := l.t.thunk[v]; rx == ownName || thunk || areaOf(l.cfg, v) != "" {
				a, known = v, true
				break
			}
		}
	}
	if !known {
		a, known = s.at[name]
	}
	if !known {
		if slices.Contains(l.t.imports, name) {
			return name, nil
		}
		if a, known = l.given[name]; !known {
			a, known = l.byName[name]
		}
	}
	if !known {
		u, ok := s.unproven[name]
		if !ok {
			return "", fmt.Errorf("%s: %s has no address", s.name, name)
		}
		a = u.address
		s.notes = append(s.notes, note{a, name, u.at})
	}
	if n, ok := l.t.thunk[a]; ok {
		return n, nil
	}
	p := l.pieceOf(a)
	if p == nil {
		for _, n := range l.lib {
			if n.address == a {
				return n.name, nil
			}
		}
		return "", fmt.Errorf("%s: %s means address 0x%08x, which is outside code and data", s.name, name, a)
	}
	for { // two files may use one name for two things
		was, ok := l.names[name]
		if !ok {
			l.names[name] = a
			break
		}
		if was == a {
			break
		}
		name += "~"
	}
	p.publish(name, a-p.start)
	return name, nil
}

func hex32(s string) uint32 {
	var v uint32
	_, _ = fmt.Sscanf(s, "%x", &v)
	return v
}

// object is one object file of the link.
type objectFile struct {
	name string
	data []byte
}

// firstObject gives the order of segments and imports, and the entry point. startupNames are the names the library's
// start-up object defines, which this object therefore does not ask for.
func (l *layout) firstObject(withLibrary bool) []byte {
	names := []string{""}
	for _, k := range kinds {
		names = append(names, k.segment, k.class)
	}
	out := slices.Concat(theadr("first.asm"), lnames(names...))
	for i := range kinds {
		out = append(out, segdef(0, 2+2*i, 3+2*i)...)
	}
	flat := len(names) + 1
	out = slices.Concat(out, lnames("FLAT", "DGROUP"), grpdef(flat), grpdef(flat+1, 6, 5, 4, 3, 2))
	ext := slices.Clone(l.t.imports)
	for _, n := range l.lib {
		own := []string(nil)
		if l.cfg.Library != nil {
			own = l.cfg.Library.StartupNames
		}
		if n.address != l.cfg.Areas["code"].Start && n.address != l.cfg.Export.Address && !slices.Contains(own, n.name) {
			ext = append(ext, n.name)
		}
	}
	for chunk := range slices.Chunk(ext, 30) {
		out = append(out, extdef(chunk)...)
	}
	return append(out, modend(!withLibrary)...)
}

func (l *layout) object(p *piece) []byte {
	var kind struct{ segment, class string }
	for _, k := range kinds {
		if k.name == p.kind {
			kind.segment, kind.class = k.segment, k.class
		}
	}
	head := fmt.Sprintf("cut_%08x", p.start)
	if p.src != nil {
		head = p.src.file
	}
	out := slices.Concat(theadr(head), lnames("", kind.segment, kind.class), segdef(p.end-p.start, 2, 3))
	if p.kind != "code" {
		out = slices.Concat(out, lnames("DGROUP"), grpdef(4, 1))
	}
	ext := map[string]int{}
	var order []string
	for _, r := range p.fix {
		if r.kind == toName && ext[r.name] == 0 {
			order = append(order, r.name)
			ext[r.name] = len(order)
		}
	}
	for chunk := range slices.Chunk(order, 20) {
		out = append(out, extdef(chunk)...)
	}
	pub := slices.Clone(p.publics)
	slices.SortStableFunc(pub, func(a, b public) int { return cmp.Compare(a.off, b.off) })
	for chunk := range slices.Chunk(pub, 20) {
		out = append(out, pubdef(1, chunk)...)
	}
	if slices.ContainsFunc(p.publics, func(x public) bool { return x.name == l.cfg.Export.Name }) {
		out = append(out, expdef(l.cfg.Export.Name)...)
	}
	if p.data != nil {
		fix := slices.Clone(p.fix)
		slices.SortStableFunc(fix, func(a, b reference) int { return a.at - b.at })
		k := 0
		for at := 0; at < len(p.data); {
			end := min(at+1000, len(p.data))
			var here []reference
			for k < len(fix) && fix[k].at < end {
				here = append(here, fix[k])
				end = max(end, fix[k].at+4)
				k++
			}
			out = append(out, ledata(1, uint32(at), p.data[at:end])...) //nolint:gosec // G115: inside one image
			var list []fixup
			for _, r := range here {
				f := fixup{at: r.at - at, relative: r.relative, target: 1}
				if r.kind == toName {
					f.external, f.target = true, ext[r.name]
				}
				list = append(list, f)
			}
			if len(list) > 0 {
				out = append(out, fixupp(list)...)
			}
			at = end
		}
	}
	return append(out, modend(false)...)
}

// objects are the files of the link in the order the linker takes them.
func (l *layout) objects(withLibrary bool) []objectFile {
	if p := l.pieceOf(l.cfg.Export.Address); p != nil {
		p.publish(l.cfg.Export.Name, l.cfg.Export.Address-p.start)
	}
	for _, n := range l.inside {
		if p := l.pieceOf(n.address); p != nil {
			p.publish(n.name, n.address-p.start)
		}
	}
	out := []objectFile{{"first.obj", l.firstObject(withLibrary)}}
	for _, k := range kinds {
		for _, p := range l.pieces[k.name] {
			out = append(out, objectFile{fmt.Sprintf("p%05d.obj", len(out)), l.object(p)})
		}
	}
	return out
}
