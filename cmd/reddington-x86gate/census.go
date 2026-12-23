package main

import (
	"bytes"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
)

// runCensus sorts the program functions of a project's table that the function list does not hold yet by shape (leaf,
// one-call, calls, thunk, fragment, no-return, undecoded) and prints the totals. With --out it also writes each
// function's address, size and shape. It reads the target and never compiles.
func runCensus(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate census", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	target := fs.String("target", "", "the original program (read only)")
	table := fs.String("table", "", "the project's table of trusted functions, tables/functions.csv")
	list := fs.String("functions", "", "the function list of matched functions, .reddington/functions.toml (optional)")
	out := fs.String("out", "", "write address,size,shape for every unmatched function to this file (optional)")
	if err := fs.Parse(args); err != nil {
		return usageError(stderr, "census: "+err.Error())
	}
	if *target == "" || *table == "" {
		return usageError(stderr, "census needs --target and --table")
	}
	data, err := os.ReadFile(*target)
	if err != nil {
		return usageError(stderr, "census: "+err.Error())
	}
	img, err := pe.Parse(data)
	if err != nil {
		return usageError(stderr, "census: "+err.Error())
	}
	raw, err := os.ReadFile(*table)
	if err != nil {
		return usageError(stderr, "census: "+err.Error())
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return usageError(stderr, "census: "+*table+": "+err.Error())
	}
	matched := map[uint32]bool{}
	if *list != "" {
		fns, err := gate.LoadFunctions(*list, "")
		if err != nil {
			return usageError(stderr, "census: "+err.Error())
		}
		for _, f := range fns {
			matched[f.Address] = true
		}
	}
	res, err := census.Count(rows, matched, img.ReadAt)
	if err != nil {
		return usageError(stderr, "census: "+err.Error())
	}
	_, _ = fmt.Fprintln(stdout, res.Summary())
	if *out == "" {
		return 0
	}
	var buf bytes.Buffer
	if err := res.WriteCSV(&buf); err != nil {
		return usageError(stderr, "census: "+err.Error())
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o750); err != nil {
		return usageError(stderr, "census: "+err.Error())
	}
	if err := os.WriteFile(*out, buf.Bytes(), 0o644); err != nil { //nolint:gosec // G306: a table of the repository
		return usageError(stderr, "census: "+err.Error())
	}
	return 0
}
