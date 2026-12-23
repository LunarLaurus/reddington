package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/similar"
)

// runSimilar ranks, for every program function of the table that the function list does not hold, the matched
// functions whose code is closest to it, and writes them with their sources to --out: the best examples to start
// writing that function from. It reads the target and never compiles.
func runSimilar(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-x86gate similar", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	target := flags.String("target", "", "the original program (read only)")
	table := flags.String("table", "", "the project's table of trusted functions, tables/functions.csv")
	list := flags.String("functions", "", "the function list of matched functions, .reddington/functions.toml")
	out := flags.String("out", "", "the CSV to write: one line per function and neighbour")
	keep := flags.Int("keep", 3, "how many matched functions to list per function")
	if err := flags.Parse(args); err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	if *target == "" || *table == "" || *list == "" || *out == "" || *keep < 1 {
		return usageError(stderr, "similar needs --target, --table, --functions and --out, and --keep of 1 or more")
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	img, err := pe.Parse(data)
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return usageError(stderr, "similar: "+*table+": "+err.Error())
	}
	fns, err := gate.LoadFunctions(*list, "")
	if err != nil {
		return usageError(stderr, "similar: "+err.Error())
	}
	source := map[uint32]string{}
	known := make([]similar.Func, 0, len(fns))
	for _, f := range fns {
		if _, dup := source[f.Address]; dup {
			continue
		}
		source[f.Address] = f.Source
		known = append(known, similar.Func{Address: f.Address, Size: f.Size})
	}
	var targets []similar.Func
	for _, r := range rows {
		if _, done := source[r.Address]; !done {
			targets = append(targets, similar.Func{Address: r.Address, Size: r.Size})
		}
	}
	res, err := similar.Rank(targets, known, img.ReadAt, img.Contains, *keep)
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
