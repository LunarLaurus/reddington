package x86gate

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/twins"
)

var identifier = regexp.MustCompile(`\b[A-Za-z_][A-Za-z0-9_]*\b`)

// program16 is what twins16 knows of a 16-bit program: its bytes and the public names at each address.
type program16 struct {
	img *ne.Image
	// names are the C names at segment<<16 | offset.
	names map[uint32]string
}

// fixed says what the loader writes at a site of the function at address.
func (p program16) fixed(address uint32) twins.Fixed {
	seg := p.img.Segments[address>>16-1]
	return func(site int) (uint32, bool) {
		r, found := seg.Relocs[uint16(int(address&0xffff)+site)] //nolint:gosec // G115: inside the segment
		if !found {
			return 0, false
		}
		return uint32(r.Segment)<<16 | uint32(r.Offset), true
	}
}

// shape reads the function at address and wildcards its addresses.
func (p program16) shape(address uint32, size int) (string, []twins.Ref, bool) {
	code, err := p.img.ReadAt(address, size)
	if err != nil {
		return "", nil, false
	}
	shape, refs, ok := twins.Mask16(code, address, p.fixed(address))
	return string(shape), refs, ok
}

// selectorCells says both addresses are unnamed words of the automatic data segment that the loader fills with the same
// segment's selector. The compiler keeps one in each module that reaches far data, so twins of two modules differ in it.
func (p program16) selectorCells(a, b uint32) bool {
	auto := p.img.AutoData
	if auto == 0 || a>>16 != 0 || b>>16 != 0 || p.names[uint32(auto)<<16|a] != "" || p.names[uint32(auto)<<16|b] != "" { //nolint:gosec // G115: a segment number
		return false
	}
	relocs := p.img.Segments[auto-1].Relocs
	x, first := relocs[uint16(a)]  //nolint:gosec // G115: an offset
	y, second := relocs[uint16(b)] //nolint:gosec // G115: an offset
	return first && second && x.Segment == y.Segment
}

// renames says what the donor's source calls differently in the twin. It is false when the two differ in an address that
// no name of the source explains.
func (p program16) renames(source string, from, to []twins.Ref) (map[string]string, bool) {
	words := map[string]bool{}
	for _, w := range identifier.FindAllString(source, -1) {
		words[w] = true
	}
	out := map[string]string{}
	for i := range from {
		a, b := from[i].Target, to[i].Target
		if from[i].Offset != to[i].Offset || from[i].Len != to[i].Len {
			return nil, false
		}
		if a == b {
			continue
		}
		explained := false
		segments := []uint32{a >> 16}
		if a>>16 == 0 { // a displacement: any data segment may hold it
			segments = segments[:0]
			for _, s := range p.img.Segments {
				if !s.Code {
					segments = append(segments, uint32(s.Number)) //nolint:gosec // G115: a segment number
				}
			}
		}
		for _, seg := range segments {
			old, renamed := p.names[seg<<16|a&0xffff], p.names[seg<<16|b&0xffff]
			if old == "" || renamed == "" || !words[old] {
				continue
			}
			if was, seen := out[old]; seen && was != renamed {
				return nil, false
			}
			out[old], explained = renamed, true
		}
		if !explained && p.selectorCells(from[i].Target, to[i].Target) {
			explained = true
		}
		if !explained {
			slog.Debug("twins: unexplained address", "offset", from[i].Offset, "donor", a, "twin", b)
			return nil, false
		}
	}
	return out, true
}

// twins16 is twins for a 16-bit program. Its functions are the code symbols of the .SYM file, and a name of the donor's
// source that stands for an address the twin differs in becomes the name at the twin's address.
func twins16(data []byte, symbols, list, root, out string, stdout, stderr io.Writer) int {
	fail := func(err error) int { return usageError(stderr, "twins: "+err.Error()) }
	img, err := ne.Parse(data)
	if err != nil {
		return fail(err)
	}
	raw, err := os.ReadFile(symbols) //nolint:gosec // G304: the symbol file the operator names
	if err != nil {
		return fail(err)
	}
	syms, err := mapsym.Parse(raw)
	if err != nil {
		return fail(err)
	}
	p := program16{img: img, names: map[uint32]string{}}
	var starts []uint32
	for _, s := range syms {
		at := uint32(s.Segment)<<16 | uint32(s.Offset)
		p.names[at] = strings.TrimPrefix(s.Name, "_")
		if n := int(s.Segment); n >= 1 && n <= len(img.Segments) && img.Segments[n-1].Code {
			starts = append(starts, at)
		}
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i] < starts[j] })
	fns, err := gate.LoadFunctions(list, "")
	if err != nil {
		return fail(err)
	}
	matched := map[uint32]bool{}
	donors := map[string][]gate.Function{}
	for _, f := range fns {
		matched[f.Address] = true
		if shape, _, ok := p.shape(f.Address, f.Size); ok {
			donors[shape] = append(donors[shape], f)
		}
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return fail(err)
	}
	var report strings.Builder
	report.WriteString("address,size,from,file,status\n")
	found, written := 0, 0
	for i, at := range starts {
		if matched[at] || (i > 0 && starts[i-1] == at) {
			continue
		}
		seg := img.Segments[at>>16-1]
		end := len(seg.Data)
		for _, next := range starts[i+1:] {
			if next != at {
				if next>>16 == at>>16 {
					end = min(end, int(next&0xffff))
				}
				break
			}
		}
		off := int(at & 0xffff)
		for end > off && end <= len(seg.Data) && seg.Data[end-1] == 0x90 {
			end--
		}
		if end <= off || end > len(seg.Data) {
			continue
		}
		shape, refs, ok := p.shape(at, end-off)
		if !ok || len(donors[shape]) == 0 {
			continue
		}
		found++
		name, status, from := filepath.Base(p.names[at])+".c", "refused: the source does not name an address the twin differs in", ""
		for _, d := range donors[shape] {
			source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(d.Source))) //nolint:gosec // G304: a path from the project's own list
			if err != nil {
				status = "refused: " + err.Error()
				continue
			}
			_, donorRefs, _ := p.shape(d.Address, d.Size)
			renames, ok := p.renames(string(source), donorRefs, refs)
			if !ok {
				continue
			}
			renames[p.names[d.Address]] = p.names[at]
			_, body, _ := strings.Cut(string(source), "\n")
			body = identifier.ReplaceAllStringFunc(body, func(w string) string {
				if r, ok := renames[w]; ok {
					return r
				}
				return w
			})
			head := fmt.Sprintf("// %x:%04x OPEN flags=%s size=%d\n", at>>16, off, d.Flags, end-off)
			status, from = place(filepath.Join(out, name), head+body), d.AddressText
			break
		}
		if status == "written" {
			written++
		}
		fmt.Fprintf(&report, "%x:%04x,%d,%s,%s,%s\n", at>>16, off, end-off, from, name, csvField(status))
	}
	if err := os.WriteFile(filepath.Join(out, "twins.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return fail(err)
	}
	_, _ = fmt.Fprintf(stdout, "%d twins: %d written, %d refused\n", found, written, found-written)
	return 0
}
