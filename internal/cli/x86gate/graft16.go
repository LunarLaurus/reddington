package x86gate

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/similar"
	"reddington/internal/adapters/x86/twins"
)

// grafter writes, for a target whose runs with one donor cover at least half of it, the donor's source with the target's
// header, its name, and the names the runs show the target to use instead. The result is a first try, not a match.
func (p program16) grafter(symbols, out string, stdout io.Writer) (
	func(map[uint32]gate.Function, map[uint32][]similar.Line, []similar.Run) error, error) {
	raw, err := os.ReadFile(symbols) //nolint:gosec // G304: the symbol file the operator names
	if err != nil {
		return nil, err
	}
	syms, err := mapsym.Parse(raw)
	if err != nil {
		return nil, err
	}
	p.names = map[uint32]string{}
	for _, s := range syms {
		p.names[uint32(s.Segment)<<16|uint32(s.Offset)] = strings.TrimPrefix(s.Name, "_")
	}
	if err := os.MkdirAll(out, 0o750); err != nil {
		return nil, err
	}
	refs := func(f gate.Function) []twins.Ref {
		_, r, _ := p.shape(f.Address, f.Size)
		return r
	}
	return func(listed map[uint32]gate.Function, code map[uint32][]similar.Line, runs []similar.Run) error {
		covered := map[uint32]int{}
		var donor uint32
		for _, r := range runs {
			covered[r.Donor] += r.Bytes
			if covered[r.Donor] > covered[donor] || (covered[r.Donor] == covered[donor] && r.Donor < donor) {
				donor = r.Donor
			}
		}
		t, d := listed[runs[0].Target], listed[donor]
		if covered[donor]*2 < t.Size {
			return nil
		}
		source, err := os.ReadFile(d.Source)
		if err != nil {
			return err
		}
		words := map[string]bool{}
		for _, w := range identifier.FindAllString(string(source), -1) {
			words[w] = true
		}
		var pairs [][2]uint32
		for _, r := range runs {
			if r.Donor == donor {
				pairs = append(pairs, similar.PairRefs(r, code[t.Address], code[donor], refs(t), refs(d))...)
			}
		}
		renames := p.voted(words, pairs)
		renames[p.names[donor]] = p.names[t.Address]
		_, body, _ := strings.Cut(string(source), "\n")
		body = identifier.ReplaceAllStringFunc(body, func(w string) string {
			if r, ok := renames[w]; ok {
				return r
			}
			return w
		})
		if p.names[t.Address] == "" || p.names[donor] == "" {
			return nil // without both names there is no file to write and nothing to rename to
		}
		name := filepath.Base(p.names[t.Address]) + ".c"
		// A graft that no longer calls what the target calls can score nearer and still be wrong.
		if lost := uncalled(body, p.called(refs(t))); len(lost) > 0 {
			_, _ = fmt.Fprintf(stdout, "no graft for %s from %s: it would not call %s\n", name, p.names[donor], strings.Join(lost, ", "))
			return nil
		}
		head := fmt.Sprintf("// %x:%04x OPEN flags=%s size=%d\n// OPEN: grafted from %s. Check its logic against the target.\n", t.Address>>16, t.Address&0xffff, t.Flags, t.Size, p.names[donor])
		_, _ = fmt.Fprintf(stdout, "graft %s from %s: %d of %d bytes shared\n", name, p.names[donor], covered[donor], t.Size)
		return os.WriteFile(filepath.Join(out, name), []byte(head+body), 0o644) //nolint:gosec // G306: a source
	}, nil
}

// called are the names of the public functions the references reach.
func (p program16) called(refs []twins.Ref) []string {
	var out []string
	for _, r := range refs {
		seg := int(r.Target >> 16)
		if name := p.names[r.Target]; name != "" && r.Len >= 2 && seg >= 1 && seg <= len(p.img.Segments) && p.img.Segments[seg-1].Code {
			out = append(out, name)
		}
	}
	return out
}

var (
	cComment = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*`)
	cDecl    = regexp.MustCompile(`(?m)^extern [^\n]*$`)
)

// uncalled are the names that body neither calls nor otherwise mentions outside its declarations and comments.
func uncalled(body string, names []string) []string {
	words := identifier.FindAllString(cDecl.ReplaceAllString(cComment.ReplaceAllString(body, ""), ""), -1)
	var out []string
	for _, n := range names {
		if !slices.Contains(words, n) && !slices.Contains(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// voted turns paired addresses into renames of the source's words: each name becomes the one it stands against most often.
func (p program16) voted(words map[string]bool, pairs [][2]uint32) map[string]string {
	votes := map[string]map[string]int{}
	for _, pair := range pairs {
		a, b := pair[0], pair[1]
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
			if votes[old] == nil {
				votes[old] = map[string]int{}
			}
			votes[old][renamed]++
		}
	}
	out := map[string]string{}
	for old, to := range votes {
		names := make([]string, 0, len(to))
		for n := range to {
			names = append(names, n)
		}
		sort.Slice(names, func(i, j int) bool {
			if to[names[i]] != to[names[j]] {
				return to[names[i]] > to[names[j]]
			}
			return names[i] < names[j]
		})
		if names[0] != old {
			out[old] = names[0]
		}
	}
	return out
}
