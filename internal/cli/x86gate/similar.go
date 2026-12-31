package x86gate

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/similar"
	"reddington/internal/settings"
)

// runSimilar ranks, for every program function of the table that the function list does not hold, the matched
// functions whose code is closest to it, and writes them with their sources to --out: the best examples to start
// writing that function from. It reads the target and never compiles.
func runSimilar(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate similar", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	target := set.String(settings.Target)
	table := set.String(settings.X86Table)
	list := set.String(settings.X86FunctionList)
	out := set.String(settings.X86Out)
	keep := set.Int(settings.X86Keep)
	libs := set.List(settings.X86Lib)
	least := set.Int(settings.X86Runs)
	graft := set.String(settings.X86Graft)
	symbols := set.String(settings.X86SymbolsFile)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	if *least > 0 && *target != "" && gate.Segmented(*target) {
		if *list == "" || *out == "" {
			return usageError(stderr, "similar: --runs needs --target, --functions and --out")
		}
		if *graft != "" && *symbols == "" {
			return usageError(stderr, "similar: --graft of a 16-bit program needs --symbols")
		}
		if err := runRuns16(*target, *symbols, *list, *out, *graft, *least, stdout); err != nil {
			return usageError(stderr, "similar: "+err.Error())
		}
		return 0
	}
	if *target == "" || *table == "" || (*list == "" && len(*libs) == 0) || *out == "" || *keep < 1 {
		return usageError(stderr, "similar needs --target, --table, --functions (or --lib) and --out, and --keep of 1 or more")
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	img, err := pe.Parse(data)
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	if *least > 0 {
		if *list == "" {
			return usageError(stderr, "similar: --runs needs --functions")
		}
		if *graft != "" {
			if err := os.MkdirAll(*graft, 0o750); err != nil {
				return usageError(stderr, "similar: "+err.Error())
			}
		}
		if err := runRuns(img, *list, *out, *graft, *least, stdout); err != nil {
			return usageError(stderr, "similar: "+err.Error())
		}
		return 0
	}
	if *graft != "" && *least == 0 {
		return usageError(stderr, "similar: --graft needs --runs")
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return usageError(stderr, "similar: "+*table+": "+err.Error())
	}
	// The examples are the matched functions of --functions, or with --lib the functions of compiled objects.
	source := map[uint32]string{}
	var known []similar.Func
	read, done := similar.Reader(img.ReadAt), map[uint32]bool{}
	if *list != "" {
		fns, err := gate.LoadFunctions(*list, "")
		if err != nil {
			return usageError(stderr, "similar: "+err.Error())
		}
		for _, f := range fns {
			done[f.Address] = true
			if _, dup := source[f.Address]; dup || len(*libs) > 0 {
				continue
			}
			source[f.Address] = f.Source
			known = append(known, similar.Func{Address: f.Address, Size: f.Size})
		}
	}
	if len(*libs) > 0 && len(rows) > 0 {
		var cands []libmatch.Candidate
		for _, path := range *libs {
			got, err := libraryCandidates(path, map[string]int{})
			if err != nil {
				return usageError(stderr, "similar: "+err.Error())
			}
			if len(got) > 0 && got[0].Code == nil {
				return usageError(stderr, "similar: "+path+" is a signature store, which holds no bytes; give the library")
			}
			cands = append(cands, got...)
		}
		known, read, source = libraryExamples(cands, rows[0].Address, img.ReadAt)
	}
	var targets []similar.Func
	for _, r := range rows {
		if !done[r.Address] {
			targets = append(targets, similar.Func{Address: r.Address, Size: r.Size})
		}
	}
	res, err := similar.Rank(targets, known, read, img.Contains, *keep)
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	var b strings.Builder
	b.WriteString("address,size,instructions,rank,neighbour,score,distance,run,source\n")
	for _, r := range res {
		for i, n := range r.Neighbours {
			fmt.Fprintf(&b, "0x%08x,%d,%d,%d,0x%08x,%.3f,%d,%d,%s\n", r.Address, r.Size, r.Length, i+1, n.Address, n.Score,
				n.Distance, n.Run, csvField(source[n.Address]))
		}
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o644); err != nil { //nolint:gosec // G306: a report
		return usageError(stderr, "similar: "+err.Error())
	}
	_, _ = fmt.Fprintf(stdout, "%d functions ranked against %d matched\n", len(res), len(known))
	return 0
}

// libraryBase is where library functions are put so that similar can read them: above any 32-bit program.
const libraryBase = 0xf0000000

// libraryExamples gives each function of a library an address of its own. The fields a relocation fills hold inside,
// an address of the program, so that they are masked as the program's own addresses are.
func libraryExamples(cands []libmatch.Candidate, inside uint32, program similar.Reader) ([]similar.Func, similar.Reader, map[uint32]string) {
	code, names := map[uint32][]byte{}, map[uint32]string{}
	known := make([]similar.Func, 0, len(cands))
	at := uint32(libraryBase)
	for _, c := range cands {
		b := append([]byte(nil), c.Code...)
		for i := 0; i+4 <= len(b) && i+4 <= len(c.Mask); i++ {
			if c.Mask[i] {
				binary.LittleEndian.PutUint32(b[i:], inside)
				i += 3
			}
		}
		code[at], names[at] = b, c.Member+":"+c.Name
		known = append(known, similar.Func{Address: at, Size: len(b)})
		at += uint32(len(b)) + 1 //nolint:gosec // G115: libraries are far smaller than the space above libraryBase
	}
	read := func(va uint32, n int) ([]byte, error) {
		if b, ok := code[va]; ok {
			return b, nil
		}
		return program(va, n)
	}
	return known, read, names
}
