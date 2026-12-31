package x86gate

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/classes"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/seedgen"
	"reddington/internal/adapters/x86/seeds"
	"reddington/internal/settings"
)

// runSeeds writes, for every program function the list does not hold whose instructions are a field getter, a setter,
// a store of a constant or a returned constant, the candidate of the given round: round r is the r-th of seeds.Candidates
// for that function. A driver gates a round's candidates, keeps the SAME ones and runs the next round for the rest. The
// switch sets are --flags, or the three the matched functions use most.
func runSeeds(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate seeds", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	list := set.String(settings.X86FunctionList)
	out := set.String(settings.X86Out)
	round := set.Int(settings.X86Round)
	flagSets := set.List(settings.X86SwitchSets)
	lifting := set.Bool(settings.X86Lift)
	compiler := set.String(settings.X86Compiler)
	classFile := set.String(settings.X86Classes)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "seeds: "+err.Error())
	}
	var members map[uint32][]classes.Row
	if *classFile != "" {
		f, err := os.Open(*classFile)
		if err != nil {
			return usageError(stderr, "seeds: "+err.Error())
		}
		members, err = classes.ReadRows(f)
		_ = f.Close()
		if err != nil {
			return usageError(stderr, "seeds: "+*classFile+": "+err.Error())
		}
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
	sets := *flagSets
	if len(sets) == 0 {
		sets = seedgen.CommonFlags(fns, 3)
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
	seenAddress := map[uint32]bool{}
	for _, r := range rows {
		if matched[r.Address] {
			continue
		}
		if members != nil {
			// The methods table lists a function once for each exported name, and a program whose linker folded
			// identical functions has two names at one address. One draft serves both: the gate compares the bytes.
			if seenAddress[r.Address] {
				continue
			}
			seenAddress[r.Address] = true
		}
		code, err := img.ReadAt(r.Address, r.Size)
		if err != nil {
			return usageError(stderr, "seeds: "+err.Error())
		}
		kind, cands, ok := reader(*lifting, *compiler)(code, r.Address, img, sets)
		if named := members[r.Address]; len(named) > 0 {
			// A member the classes run named is drafted as its method against the class header, when the header names
			// the member it touches. Otherwise the ordinary candidates stand.
			if facts, isSeed := seeds.Read(code); isSeed {
				if drafts := classes.DraftsAt(named, facts, sets); len(drafts) > 0 {
					// The class drafts come first, and the ordinary candidates follow them, so that a later round
					// still has a form to try when a draft is DIFFERENT.
					kind, ok = string(facts.Kind), true
					var first []seedgen.Candidate
					for _, d := range drafts {
						first = append(first, seedgen.Candidate{Form: d.Form, Flags: d.Flags, Render: d.Render})
					}
					cands = append(first, cands...)
				}
			}
		}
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
		if err := os.WriteFile(filepath.Join(*out, name), []byte(c.Render(r.Address, r.Size)), 0o644); err != nil { //nolint:gosec // G306: a candidate source
			return usageError(stderr, "seeds: "+err.Error())
		}
		written++
		fmt.Fprintf(&report, "0x%08x,%d,%s,%s,%s,%s\n", r.Address, r.Size, kind, csvField(c.Form), csvField(c.Flags), name)
	}
	if err := os.WriteFile(filepath.Join(*out, "seeds.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return usageError(stderr, "seeds: "+err.Error())
	}
	// Every function with a call that neither reader takes, with the wrapper reader's reason.
	if err := os.WriteFile(filepath.Join(*out, "refused.csv"), []byte(refused.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return usageError(stderr, "seeds: "+err.Error())
	}
	_, _ = fmt.Fprintf(stdout,
		"round %d: %d candidates of %d seed functions (get %d, set %d, store %d, const %d, call %d, ctor %d, dtor %d)\n",
		*round, written, eligible, kinds[string(seeds.KindGet)], kinds[string(seeds.KindSet)], kinds[string(seeds.KindStore)],
		kinds[string(seeds.KindConst)], kinds["call"], kinds["ctor"], kinds["dtor"])
	return 0
}

// reader is the seed readers, with the lifter in the compiler's dialect when lifting.
func reader(lifting bool, compiler string) func([]byte, uint32, *pe.Image, []string) (string, []seedgen.Candidate, bool) {
	if lifting {
		dialect := lift.DialectFor(compiler)
		return func(code []byte, va uint32, img *pe.Image, sets []string) (string, []seedgen.Candidate, bool) {
			return seedgen.ForLifted(code, va, img, sets, dialect)
		}
	}
	return seedgen.For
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
