package x86gate

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/similar"
	"reddington/internal/adapters/x86/twins"
)

// function16 is a 16-bit function as one token per instruction, addresses wildcarded, and each token's addresses.
type function16 struct {
	toks []string
	refs [][]twins.Ref
}

func (p program16) tokens(address uint32, size int) (function16, bool) {
	shape, refs, ok := p.shape(address, size)
	code, err := p.img.ReadAt(address, size)
	if !ok || err != nil {
		return function16{}, false
	}
	var f function16
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 16)
		if err != nil || inst.Len == 0 {
			return function16{}, false
		}
		var in []twins.Ref
		for _, r := range refs {
			if r.Offset >= at && r.Offset < at+inst.Len {
				in = append(in, r)
			}
		}
		f.toks, f.refs = append(f.toks, shape[at:at+inst.Len]), append(f.refs, in)
		at += inst.Len
	}
	return f, true
}

// aligned16 renames, for the addresses of instructions that line up, the donor's names to the target's. The first
// pairing of a name wins.
func (p program16) aligned16(donor, target function16) map[string]string {
	out := map[string]string{}
	pairs := similar.Aligned(donor.toks, target.toks)
	for i := len(pairs) - 1; i >= 0; i-- { // front to back
		x, y := donor.refs[pairs[i][0]], target.refs[pairs[i][1]]
		for k := 0; k < len(x) && k < len(y); k++ {
			a, b := x[k].Target, y[k].Target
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
				other := seg
				if a>>16 != 0 {
					other = b >> 16
				}
				old, renamed := p.names[seg<<16|a&0xffff], p.names[other<<16|b&0xffff]
				if _, seen := out[old]; !seen && old != "" && renamed != "" {
					out[old] = renamed
				}
			}
		}
	}
	return out
}

// basedon16 is basedon for a 16-bit program: for each function of the .SYM file that the list does not hold, the source
// of the closest matched one with the names it differs in exchanged, as NAME.c. The search takes it with --draft-dir.
func basedon16(data []byte, symbols, list, root, out string, minScore int, stdout, stderr io.Writer) int {
	fail := func(err error) int { return usageError(stderr, "basedon: "+err.Error()) }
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
	decoded := map[uint32]function16{}
	donors := map[uint32]gate.Function{}
	var known []similar.Sequence
	for _, f := range fns {
		if _, twice := donors[f.Address]; twice {
			continue
		}
		if d, ok := p.tokens(f.Address, f.Size); ok {
			donors[f.Address], decoded[f.Address] = f, d
			known = append(known, similar.Sequence{Address: f.Address, Tokens: d.toks})
		}
	}
	var targets []similar.Sequence
	size := map[uint32]int{}
	for i, at := range starts {
		if _, done := donors[at]; done || (i > 0 && starts[i-1] == at) {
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
		if d, ok := p.tokens(at, end-off); ok {
			decoded[at], size[at] = d, end-off
			targets = append(targets, similar.Sequence{Address: at, Tokens: d.toks})
		}
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return fail(err)
	}
	var report strings.Builder
	report.WriteString("address,size,from,score,file\n")
	written := 0
	for _, r := range similar.Closest(targets, known, 1) {
		if len(r.Neighbours) == 0 || r.Neighbours[0].Score*100 < float64(minScore) {
			continue
		}
		n := r.Neighbours[0]
		donor := donors[n.Address]
		source, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(donor.Source))) //nolint:gosec // G304: a path from the project's own list
		if err != nil {
			return fail(err)
		}
		renames := p.aligned16(decoded[n.Address], decoded[r.Address])
		renames[p.names[donor.Address]] = p.names[r.Address]
		_, body, _ := strings.Cut(string(source), "\n")
		body = identifier.ReplaceAllStringFunc(body, func(w string) string {
			if to, ok := renames[w]; ok {
				return to
			}
			return w
		})
		head := fmt.Sprintf("// %x:%04x OPEN flags=%s size=%d\n", r.Address>>16, r.Address&0xffff, donor.Flags, size[r.Address])
		name := filepath.Base(p.names[r.Address]) + ".c"
		if place(filepath.Join(out, name), head+body) != "written" {
			continue
		}
		written++
		fmt.Fprintf(&report, "%x:%04x,%d,%s,%.3f,%s\n", r.Address>>16, r.Address&0xffff, size[r.Address], donor.AddressText, n.Score, name)
	}
	if err := os.WriteFile(filepath.Join(out, "basedon.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return fail(err)
	}
	_, _ = fmt.Fprintf(stdout, "%d drafts written for %d functions\n", written, len(targets))
	return 0
}
