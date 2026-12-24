package main

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/ctors"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/seedgen"
	"reddington/internal/settings"
)

// roundEntry is one seed function and its candidates, in the order the readers give them.
type roundEntry struct {
	row   census.Row
	kind  string
	cands []seedgen.Candidate
}

// runRounds drives the seed readers to the end: round r writes the r-th candidate of every seed function not yet
// accepted, gates them all at --max-masked 0 with symbols resolved from their names, and keeps the SAME ones in
// <out>/accepted with a row each in <out>/accepted.csv. It stops when no function has a candidate left.
//
// The gate takes sources relative to the working directory and inside it, so rounds resolves every path it is given
// first and then works inside --out, where each round's sources are written to roundN/. Generated sources include
// nothing, so --include-dir is refused.
func runRounds(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate rounds", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	table := c.set.String(settings.X86Table)
	out := c.set.String(settings.X86Out)
	maxRounds := c.set.Int(settings.X86MaxRounds)
	jobs := c.set.Int(settings.X86Jobs)
	flagSets := c.set.List(settings.X86SwitchSets)
	if err := parse(fs, args, c, namedFlag{"--table", table}, namedFlag{"--out", out}); err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	switch {
	case len(*c.includeDirs) > 0:
		return usageError(stderr, "rounds: generated sources include nothing, so --include-dir is not used")
	case *c.maxMasked != 0:
		return usageError(stderr, "rounds: only --max-masked 0 is kept")
	case *maxRounds < 1 || *jobs < 1:
		return usageError(stderr, "rounds: --max-rounds and --jobs must be 1 or more")
	}
	if _, err := os.Stat(*out); err == nil {
		return usageError(stderr, "rounds: "+*out+" exists; each run writes a new folder")
	}
	*c.fromNames = true
	cfg, fns, err := c.load(stderr)
	if err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	entries, err := seedEntries(cfg.Target, *table, fns, *flagSets)
	if err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	if cfg.Target, err = filepath.Abs(cfg.Target); err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	if cfg.CompilerDir, err = filepath.Abs(cfg.CompilerDir); err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	if strings.ContainsAny(cfg.CompilerProgram, `/\`) {
		if cfg.CompilerProgram, err = filepath.Abs(cfg.CompilerProgram); err != nil {
			return usageError(stderr, "rounds: "+err.Error())
		}
	}
	dir, err := filepath.Abs(*out)
	if err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	if err := os.MkdirAll(filepath.Join(dir, "accepted"), 0o750); err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	back, err := os.Getwd()
	if err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	if err := os.Chdir(dir); err != nil {
		return usageError(stderr, "rounds: "+err.Error())
	}
	defer func() { _ = os.Chdir(back) }()
	prefix := commonPrefix(fns)
	accepted := map[uint32]bool{}
	taken := map[uint32]bool{} // the list's functions and the extra functions of kept sources: never written again
	for _, f := range fns {
		taken[f.Address] = true
	}
	keptSymbols := map[string]uint32{} // the names the accepted sources need beyond the project's map
	var report strings.Builder
	report.WriteString("address,size,kind,form,flags,file\n")
	for r := 0; r < *maxRounds; r++ {
		roundDir := fmt.Sprintf("round%d", r)
		var list strings.Builder
		files := map[string]roundEntry{}
		roundSyms := cfg.Symbols
		for _, e := range entries {
			if accepted[e.row.Address] || taken[e.row.Address] || r >= len(e.cands) || anyTaken(taken, e.cands[r].Extra) {
				continue
			}
			merged, ok := withSymbols(roundSyms, e.cands[r].Symbols)
			if !ok {
				continue // its names disagree with the map or with another candidate of the round: its next candidate, next round
			}
			roundSyms = merged
			if len(files) == 0 {
				if err := os.MkdirAll(roundDir, 0o750); err != nil {
					return usageError(stderr, "rounds: "+err.Error())
				}
			}
			cand := e.cands[r]
			name := fmt.Sprintf("%s%08x", prefix, e.row.Address)
			src := roundDir + "/" + name + ".cpp"
			if err := os.WriteFile(src, []byte(cand.Render(e.row.Address, e.row.Size)), 0o644); err != nil { //nolint:gosec // G306: a candidate source
				return usageError(stderr, "rounds: "+err.Error())
			}
			fmt.Fprintf(&list, "[[function]]\nname = %q\nsource = %q\naddress = \"0x%08x\"\nsize = %d\nflags = %q\n\n",
				name, src, e.row.Address, e.row.Size, cand.Flags)
			for _, h := range cand.Extra {
				fmt.Fprintf(&list, "[[function]]\nname = \"%s%08x\"\nsource = %q\naddress = \"0x%08x\"\nsize = %d\nflags = %q\n\n",
					prefix, h.Address, src, h.Address, h.Size, cand.Flags)
			}
			files[name] = e
		}
		if len(files) == 0 {
			break
		}
		round, err := gate.ParseFunctions([]byte(list.String()))
		if err != nil {
			return usageError(stderr, "rounds: "+err.Error())
		}
		roundCfg := cfg
		roundCfg.Symbols = roundSyms
		results := gate.RunAll(context.Background(), roundCfg, round, *jobs, runner)
		var lines strings.Builder // the gate's line for each function, as regress prints it, and the summary
		for _, res := range results {
			fmt.Fprintf(&lines, "%s 0x%08x %d %s %s\n", res.Function.Name, res.Function.Address, res.Function.Size,
				verdictWord[classify(res)], detail(res))
		}
		fmt.Fprintln(&lines, summarize(results).line())
		if err := os.WriteFile(filepath.Join(roundDir, "gate.txt"), []byte(lines.String()), 0o644); err != nil { //nolint:gosec // G306: a report
			return usageError(stderr, "rounds: "+err.Error())
		}
		kept := 0
		good := sameSources(results)
		for _, res := range results {
			e, own := files[res.Function.Name]
			if !own || !good[res.Function.Source] {
				continue // another function of a source (kept with it), or a source whose functions are not all the target's
			}
			raw, err := os.ReadFile(res.Function.Source)
			if err != nil {
				return usageError(stderr, "rounds: "+err.Error())
			}
			file := res.Function.Name + ".cpp"
			if err := os.WriteFile(filepath.Join("accepted", file), raw, 0o644); err != nil { //nolint:gosec // G306: an accepted source
				return usageError(stderr, "rounds: "+err.Error())
			}
			cand := e.cands[r]
			fmt.Fprintf(&report, "0x%08x,%d,%s,%s,%s,%s\n", e.row.Address, e.row.Size, e.kind, csvField(cand.Form),
				csvField(cand.Flags), file)
			for _, h := range cand.Extra {
				fmt.Fprintf(&report, "0x%08x,%d,%s,%s,%s,%s\n", h.Address, h.Size, e.kind, csvField(cand.Form+" (with it)"),
					csvField(cand.Flags), file)
				taken[h.Address] = true
			}
			for name, addr := range newSymbols(cfg.Symbols, cand.Symbols) {
				keptSymbols[name] = addr
			}
			accepted[e.row.Address] = true
			kept++
		}
		_, _ = fmt.Fprintf(stdout, "round %d: %d candidates: %s; kept %d\n", r, len(files), summarize(results).line(), kept)
	}
	if err := os.WriteFile("accepted.csv", []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return usageError(stderr, "rounds: "+err.Error())
	}
	if len(keptSymbols) > 0 {
		if err := os.WriteFile("accepted-symbols.toml", []byte(symbolsTOML(keptSymbols)), 0o644); err != nil { //nolint:gosec // G306: a report
			return usageError(stderr, "rounds: "+err.Error())
		}
	}
	_, _ = fmt.Fprintf(stdout, "accepted: %d of %d seed functions\n", len(accepted), len(entries))
	return 0
}

// sameSources is the set of sources every function of which is SAME with nothing masked: a source that holds a start-up
// and an exit function is kept only when both are the target's.
func sameSources(results []gate.Result) map[string]bool {
	good, bad := map[string]bool{}, map[string]bool{}
	for _, res := range results {
		if classify(res) == classSame && res.Verdict.Masked == 0 {
			good[res.Function.Source] = true
		} else {
			bad[res.Function.Source] = true
		}
	}
	for src := range bad {
		delete(good, src)
	}
	return good
}

// anyTaken says whether one of the extra functions is held already: by the list, or by a source kept before.
func anyTaken(taken map[uint32]bool, extra []ctors.Header) bool {
	for _, h := range extra {
		if taken[h.Address] {
			return true
		}
	}
	return false
}

// withSymbols returns base with add joined to it, as a new map, or false when add places a name of base at another
// address. base is never changed.
func withSymbols(base, add map[string]uint32) (map[string]uint32, bool) {
	for name, addr := range add {
		if have, ok := base[name]; ok && have != addr {
			return nil, false
		}
	}
	out := make(map[string]uint32, len(base)+len(add))
	for name, addr := range base {
		out[name] = addr
	}
	for name, addr := range add {
		out[name] = addr
	}
	return out, true
}

// newSymbols returns the names of add that the project's map does not hold at the same address. A name the map holds is
// left out of accepted-symbols.toml, which lists only what landing would have to add.
func newSymbols(known, add map[string]uint32) map[string]uint32 {
	out := map[string]uint32{}
	for name, addr := range add {
		if have, ok := known[name]; !ok || have != addr {
			out[name] = addr
		}
	}
	return out
}

// symbolsTOML writes names and addresses in the symbol map's form, sorted by name: the names the accepted sources need
// that the project's map does not hold.
func symbolsTOML(syms map[string]uint32) string {
	names := make([]string, 0, len(syms))
	for name := range syms {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString("# The names the accepted sources need beyond the project's symbol map, with the addresses the target gives them.\n")
	for _, name := range names {
		fmt.Fprintf(&b, "\n[[symbol]]\nname = %q\naddress = \"0x%08x\"\n", name, syms[name])
	}
	return b.String()
}

// seedEntries reads the target and the table and returns every seed function the list does not hold, with its
// candidates under the given switch sets, or under the three the list uses most.
func seedEntries(target, table string, fns []gate.Function, flagSets []string) ([]roundEntry, error) {
	data, err := os.ReadFile(target) //nolint:gosec // G304: the target the caller names
	if err != nil {
		return nil, err
	}
	img, err := pe.Parse(data)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(table) //nolint:gosec // G304: the table the caller names
	if err != nil {
		return nil, err
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", table, err)
	}
	matched := map[uint32]bool{}
	for _, f := range fns {
		matched[f.Address] = true
	}
	sets := flagSets
	if len(sets) == 0 {
		sets = seedgen.CommonFlags(fns, 3)
	}
	var entries []roundEntry
	for _, r := range rows {
		if matched[r.Address] {
			continue
		}
		code, err := img.ReadAt(r.Address, r.Size)
		if err != nil {
			return nil, err
		}
		if kind, cands, ok := seedgen.For(code, r.Address, img, sets); ok {
			entries = append(entries, roundEntry{row: r, kind: kind, cands: cands})
		}
	}
	return entries, nil
}
