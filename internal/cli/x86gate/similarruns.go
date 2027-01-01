package x86gate

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/similar"
	"reddington/internal/tools/headers"
)

var headerState = regexp.MustCompile(`(?m)^// (0x[0-9a-fA-F]+) (MATCH|OPEN) flags=(.*?) size=\d+`)

// header16State is headerState for a 16-bit source, whose header need not name its size: the list names its switches.
var header16State = regexp.MustCompile(`(?m)^// [0-9a-fA-F]+:[0-9a-fA-F]+ (MATCH|OPEN)\b`)

// headerOf is the state and switches a source's header gives the listed function; ok is false without such a header.
func headerOf(text []byte, f gate.Function) (state, flags string, ok bool) {
	text = bytes.ReplaceAll(text, []byte("\r"), nil)
	if m := headerState.FindSubmatch(text); m != nil {
		return string(m[2]), string(m[3]), true
	}
	if m := header16State.FindSubmatch(text); m != nil {
		return string(m[1]), f.Flags, true
	}
	return "", "", false
}

// runRuns writes, for every listed function whose source says OPEN, the stretches of instructions that another listed
// function with the same switches has too: parts of its source may be taken from that one's.
func runRuns(img *pe.Image, list, out, graft string, least int, stdout io.Writer) error {
	return writeRuns(list, out, graft, least, stdout, func(f gate.Function) ([]similar.Line, bool, error) {
		raw, err := img.ReadAt(f.Address, f.Size)
		if err != nil {
			return nil, false, err
		}
		lines, ok := similar.Lines(raw, f.Address, img.Contains)
		return lines, ok, nil
	}, func(a uint32) string { return fmt.Sprintf("0x%08x", a) }, nil)
}

// runRuns16 is runRuns for a 16-bit program, whose addresses are segment:offset.
func runRuns16(target, symbols, list, out, graft string, least int, stdout io.Writer) error {
	data, err := os.ReadFile(target) //nolint:gosec // G304: the program the operator names
	if err != nil {
		return err
	}
	img, err := ne.Parse(data)
	if err != nil {
		return err
	}
	p := program16{img: img}
	var hook grafting
	if graft != "" {
		if hook, err = p.grafter(symbols, graft, stdout); err != nil {
			return err
		}
	}
	return writeRuns(list, out, "", least, stdout, func(f gate.Function) ([]similar.Line, bool, error) {
		raw, err := img.ReadAt(f.Address, f.Size)
		if err != nil {
			return nil, false, err
		}
		lines, ok := similar.Lines16(raw, f.Address, p.fixed(f.Address))
		return lines, ok, nil
	}, func(a uint32) string { return fmt.Sprintf("%x:%04x", a>>16, a&0xffff) }, hook)
}

// grafting writes what the runs of one target offer as a first try.
type grafting func(map[uint32]gate.Function, map[uint32][]similar.Line, []similar.Run) error

// writeRuns is the report and the grafts, over the instruction lines decode reads and the spelling of an address.
func writeRuns(list, out, graft string, least int, stdout io.Writer,
	decode func(gate.Function) ([]similar.Line, bool, error), address func(uint32) string, hook grafting) error {
	fns, err := gate.LoadFunctions(list, "")
	if err != nil {
		return err
	}
	type info struct {
		state, flags, source string
		size                 int
	}
	known := map[uint32]info{}
	code := map[uint32][]similar.Line{}
	listed := map[uint32]gate.Function{}
	var order []uint32
	for _, f := range fns {
		if _, dup := known[f.Address]; dup {
			continue
		}
		text, err := os.ReadFile(f.Source)
		if err != nil {
			return err
		}
		state, flags, ok := headerOf(text, f)
		if !ok {
			continue
		}
		lines, ok, err := decode(f)
		if err != nil {
			return err
		}
		if !ok {
			continue
		}
		known[f.Address] = info{state, flags, f.Source, f.Size}
		code[f.Address], listed[f.Address] = lines, f
		order = append(order, f.Address)
	}
	var b strings.Builder
	b.WriteString("address,at,end,instructions,donor,donor_at,donor_state,level,source\n")
	targets, runs, grafts := 0, 0, 0
	for _, a := range order {
		if known[a].state != "OPEN" {
			continue
		}
		donors := map[uint32][]similar.Line{}
		for _, d := range order {
			if known[d].flags == known[a].flags {
				donors[d] = code[d]
			}
		}
		targets++
		shared := map[uint32]int{}
		found := similar.Runs(a, code[a], donors, least)
		if hook != nil && len(found) > 0 {
			if err := hook(listed, code, found); err != nil {
				return err
			}
		}
		for _, r := range found {
			shared[r.Donor] += r.Bytes
			level := "loose"
			if r.Exact {
				level = "exact"
			}
			d := known[r.Donor]
			fmt.Fprintf(&b, "%s,%d,%d,%d,%s,%d,%s,%s,%s\n", address(a), r.At, r.At+r.Bytes, r.Count, address(r.Donor), r.DonorAt, d.state,
				level, csvField(d.source))
			runs++
		}
		if graft == "" {
			continue
		}
		for d := range shared {
			if !likeSize(known[d].size, known[a].size) {
				delete(shared, d) // its runs are still reported: only its whole body is no candidate
			}
		}
		for i, d := range mostShared(shared, donorsPerTarget) {
			text, err := os.ReadFile(known[d].source)
			if err != nil {
				return err
			}
			cand, ok := graftSource(string(text), d, a, known[a].flags, known[a].size)
			if !ok {
				continue
			}
			name := fmt.Sprintf("%08x_%d_from_%08x%s", a, i+1, d, gate.SourceExt(known[d].source))
			if err := os.WriteFile(filepath.Join(graft, name), []byte(cand), 0o644); err != nil { //nolint:gosec // G306: a source
				return err
			}
			grafts++
		}
	}
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%d runs found for %d open functions among %d\n", runs, targets, len(order))
	if graft != "" {
		_, _ = fmt.Fprintf(stdout, "%d grafted sources in %s: offer each to keep, which takes only a nearer one\n", grafts, graft)
	}
	return nil
}

// likeSize says whether two functions are close enough in size, within a quarter, for one's whole body to be a
// candidate for the other. A far smaller body can score nearer on instruction order while being another function's logic.
func likeSize(donor, target int) bool {
	return 4*max(donor, target) <= 5*min(donor, target)
}

// donorsPerTarget is how many donors, by shared bytes, --graft writes a source from.
const donorsPerTarget = 4

// mostShared are the n donors with the most shared bytes, most first.
func mostShared(shared map[uint32]int, n int) []uint32 {
	out := make([]uint32, 0, len(shared))
	for d := range shared {
		out = append(out, d)
	}
	sort.Slice(out, func(i, j int) bool {
		if shared[out[i]] != shared[out[j]] {
			return shared[out[i]] > shared[out[j]]
		}
		return out[i] < out[j]
	})
	return out[:min(n, len(out))]
}

var symbolLine = regexp.MustCompile(`(?m)^// SYMBOL: *([^\s|]+)[ \t]*$`)

// graftSource is a donor's source as a candidate for another function: its text below the leading comments, with the
// donor's address in names replaced by the target's. ok is false when the source holds more than one function, or does
// not name its function by its address.
func graftSource(donor string, from, to uint32, flags string, size int) (string, bool) {
	// The donor's guessed name is its own: the graft is named by its address.
	donor, err := headers.Unname(strings.ReplaceAll(donor, "\r", ""))
	if err != nil {
		return "", false
	}
	old, now := fmt.Sprintf("%08x", from), fmt.Sprintf("%08x", to)
	lines := strings.Split(donor, "\n")
	k := 0
	for k < len(lines) && strings.HasPrefix(lines[k], "//") {
		k++
	}
	body := strings.ReplaceAll(strings.Join(lines[k:], "\n"), old, now)
	if headerState.MatchString(body) || !strings.Contains(body, "fn_"+now) {
		return "", false
	}
	head := fmt.Sprintf("// 0x%s OPEN flags=%s size=%d\n", now, flags, size)
	if m := symbolLine.FindStringSubmatch(strings.Join(lines[:k], "\n")); m != nil {
		head += "// SYMBOL: " + strings.ReplaceAll(m[1], old, now) + "\n"
	}
	head += "// OPEN: does not match yet.\n// Grafted from the source of 0x" + old +
		", which shares code with this function. Check its logic against the target.\n"
	return head + body, true
}
