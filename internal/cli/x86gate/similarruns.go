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
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/similar"
)

var headerState = regexp.MustCompile(`(?m)^// (0x[0-9a-fA-F]+) (MATCH|OPEN) flags=(.*?) size=\d+`)

// runRuns writes, for every listed function whose source says OPEN, the stretches of instructions that another listed
// function with the same switches has too: parts of its source may be taken from that one's.
func runRuns(img *pe.Image, list, out, graft string, least int, stdout io.Writer) error {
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
	var order []uint32
	for _, f := range fns {
		if _, dup := known[f.Address]; dup {
			continue
		}
		text, err := os.ReadFile(f.Source)
		if err != nil {
			return err
		}
		m := headerState.FindSubmatch(bytes.ReplaceAll(text, []byte("\r"), nil))
		if m == nil {
			continue
		}
		raw, err := img.ReadAt(f.Address, f.Size)
		if err != nil {
			return err
		}
		lines, ok := similar.Lines(raw, f.Address, img.Contains)
		if !ok {
			continue
		}
		known[f.Address] = info{string(m[2]), string(m[3]), f.Source, f.Size}
		code[f.Address] = lines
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
		for _, r := range similar.Runs(a, code[a], donors, least) {
			shared[r.Donor] += r.Bytes
			level := "loose"
			if r.Exact {
				level = "exact"
			}
			d := known[r.Donor]
			fmt.Fprintf(&b, "0x%08x,%d,%d,%d,0x%08x,%d,%s,%s,%s\n", a, r.At, r.At+r.Bytes, r.Count, r.Donor, r.DonorAt, d.state,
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
	donor = strings.ReplaceAll(donor, "\r", "")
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
