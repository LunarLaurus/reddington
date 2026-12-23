package main

import (
	"bytes"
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
	"reddington/internal/adapters/x86/seeds"
	"reddington/internal/adapters/x86/wrappers"
)

// seedCandidate is one candidate of either reader: the form and switch set it names, and its source.
type seedCandidate struct {
	form, flags string
	render      func(address uint32, size int) string
}

// seedFor reads code with the seed reader, then the wrapper reader, and returns the kind and the candidates in order.
// When both refuse it, the kind is the wrapper reader's reason instead.
func seedFor(code []byte, va uint32, img *pe.Image, sets []string) (string, []seedCandidate, bool) {
	if facts, ok := seeds.Read(code); ok {
		var out []seedCandidate
		for _, c := range seeds.Candidates(facts, sets) {
			out = append(out, seedCandidate{c.Form, c.Flags, c.Render})
		}
		return string(facts.Kind), out, true
	}
	where := func(a uint32) wrappers.Where {
		switch _, inData := img.DataExtent(a, 1); {
		case inData:
			return wrappers.InData
		case img.Contains(a):
			return wrappers.InCode
		}
		return wrappers.Outside
	}
	if call, ok := wrappers.Read(code, va, where); ok {
		var out []seedCandidate
		for _, c := range wrappers.Candidates(call, sets) {
			out = append(out, seedCandidate{c.Form, c.Flags, c.Render})
		}
		return "call", out, true
	}
	if ctor, why := ctors.Read(code, va, where); why == "" {
		var out []seedCandidate
		for _, c := range ctors.Candidates(ctor, sets) {
			out = append(out, seedCandidate{c.Form, c.Flags, c.Render})
		}
		return "ctor", out, true
	}
	return wrappers.Why(code, va, where), nil, false
}

// runSeeds writes, for every program function the list does not hold whose instructions are a field getter, a setter,
// a store of a constant or a returned constant, the candidate of the given round: round r is the r-th of seeds.Candidates
// for that function. A driver gates a round's candidates, keeps the SAME ones and runs the next round for the rest. The
// switch sets are --flags, or the three the matched functions use most.
func runSeeds(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate seeds", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("target", "", "the original program (read only)")
	table := fs.String("table", "", "the project's table of trusted functions, tables/functions.csv")
	list := fs.String("functions", "", "the function list of matched functions, .reddington/functions.toml")
	out := fs.String("out", "", "the folder the round's candidates and seeds.csv are written to (must not exist)")
	round := fs.Int("round", 0, "which candidate of each function to write, from 0")
	var flagSets stringList
	fs.Var(&flagSets, "flags", "a switch set to try; repeat for several (default: the three the list uses most)")
	if err := fs.Parse(args); err != nil {
		return usageError(stderr, "seeds: "+err.Error())
	}
	if *target == "" || *table == "" || *list == "" || *out == "" || *round < 0 {
		return usageError(stderr, "seeds needs --target, --table, --functions and --out, and a --round of 0 or more")
	}
	if _, err := os.Stat(*out); err == nil {
		return usageError(stderr, "seeds: "+*out+" exists; each round writes a new folder")
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "seeds: "+err.Error())
	}
	img, err := pe.Parse(data)
	if err != nil {
		return usageError(stderr, "seeds: "+err.Error())
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return usageError(stderr, "seeds: "+err.Error())
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return usageError(stderr, "seeds: "+*table+": "+err.Error())
	}
	fns, err := gate.LoadFunctions(*list, "")
	if err != nil {
		return usageError(stderr, "seeds: "+err.Error())
	}
	matched := map[uint32]bool{}
	for _, f := range fns {
		matched[f.Address] = true
	}
	sets := []string(flagSets)
	if len(sets) == 0 {
		sets = commonFlags(fns, 3)
	}
	prefix := commonPrefix(fns)
	if err := os.MkdirAll(*out, 0o750); err != nil {
		return usageError(stderr, "seeds: "+err.Error())
	}
	var report, refused strings.Builder
	report.WriteString("address,size,kind,form,flags,file\n")
	refused.WriteString("address,size,reason\n")
	kinds := map[string]int{}
	eligible, written := 0, 0
	for _, r := range rows {
		if matched[r.Address] {
			continue
		}
		code, err := img.ReadAt(r.Address, r.Size)
		if err != nil {
			return usageError(stderr, "seeds: "+err.Error())
		}
		kind, cands, ok := seedFor(code, r.Address, img, sets)
		if !ok {
			if kind != "no call" {
				fmt.Fprintf(&refused, "0x%08x,%d,%s\n", r.Address, r.Size, csvField(kind))
			}
			continue
		}
		eligible++
		kinds[kind]++
		if *round >= len(cands) {
			continue
		}
		c := cands[*round]
		name := fmt.Sprintf("%s%08x.cpp", prefix, r.Address)
		if err := os.WriteFile(filepath.Join(*out, name), []byte(c.render(r.Address, r.Size)), 0o644); err != nil { //nolint:gosec // G306: a candidate source
			return usageError(stderr, "seeds: "+err.Error())
		}
		written++
		fmt.Fprintf(&report, "0x%08x,%d,%s,%s,%s,%s\n", r.Address, r.Size, kind, csvField(c.form), csvField(c.flags), name)
	}
	if err := os.WriteFile(filepath.Join(*out, "seeds.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return usageError(stderr, "seeds: "+err.Error())
	}
	// Every function with a call that neither reader takes, with the wrapper reader's reason.
	if err := os.WriteFile(filepath.Join(*out, "refused.csv"), []byte(refused.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return usageError(stderr, "seeds: "+err.Error())
	}
	_, _ = fmt.Fprintf(stdout,
		"round %d: %d candidates of %d seed functions (get %d, set %d, store %d, const %d, call %d, ctor %d)\n",
		*round, written, eligible, kinds[string(seeds.KindGet)], kinds[string(seeds.KindSet)], kinds[string(seeds.KindStore)],
		kinds[string(seeds.KindConst)], kinds["call"], kinds["ctor"])
	return 0
}

// commonFlags returns the n switch sets the functions use most, most used first, ties in text order.
func commonFlags(fns []gate.Function, n int) []string {
	count := map[string]int{}
	for _, f := range fns {
		count[f.Flags]++
	}
	sets := make([]string, 0, len(count))
	for s := range count {
		sets = append(sets, s)
	}
	sort.Slice(sets, func(i, j int) bool {
		if count[sets[i]] != count[sets[j]] {
			return count[sets[i]] > count[sets[j]]
		}
		return sets[i] < sets[j]
	})
	if len(sets) > n {
		sets = sets[:n]
	}
	return sets
}

// commonPrefix is the part before the address in most of the list's source file names ("tl_" for "src/tl_0041c7b0.cpp"),
// or "fn_" when no name holds an address.
func commonPrefix(fns []gate.Function) string {
	count := map[string]int{}
	for _, f := range fns {
		base := filepath.Base(f.Source)
		if loc := hexInName.FindStringIndex(base); loc != nil {
			count[base[:loc[0]]]++
		}
	}
	best, most := "fn_", 0
	for p, c := range count {
		if c > most || (c == most && p < best) {
			best, most = p, c
		}
	}
	return best
}
