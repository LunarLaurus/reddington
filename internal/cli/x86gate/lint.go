package x86gate

import (
	"flag"
	"fmt"
	"io"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/textlint"
	"reddington/internal/layout"
	"reddington/internal/settings"
)

// parseRange reads LOW-HIGH, two hexadecimal addresses of which the second is the larger.
func parseRange(s string) (textlint.Range, bool) {
	low, high, found := strings.Cut(s, "-")
	number := func(t string) (uint64, bool) {
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(strings.TrimSpace(t)), "0x"), 16, 32)
		return v, err == nil
	}
	l, okLow := number(low)
	h, okHigh := number(high)
	return textlint.Range{Low: l, High: h}, found && okLow && okHigh && l < h
}

// runLint checks the text of a project's sources. It compiles nothing and reads no program.
func runLint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("reddington-x86gate lint", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	addresses := set.String(settings.X86Addresses)
	if err := set.Parse(args); err != nil {
		return usageError(stderr, "lint: "+err.Error())
	}
	space, ok := parseRange(*addresses)
	if !ok {
		return usageError(stderr, "lint: give --addresses LOW-HIGH, the hexadecimal addresses of the program's code and data")
	}
	if fs.NArg() > 1 {
		return usageError(stderr, "lint: give at most the project's folder")
	}
	root := "."
	if fs.NArg() == 1 {
		root = fs.Arg(0)
	}
	options := textlint.Options{Root: root, Addresses: space}
	// With [[version]] entries the sources and tables are those of one program: the folder named or run in, else the only one.
	place, err := layout.Find(root)
	if err != nil {
		return usageError(stderr, "lint: "+err.Error())
	}
	if len(place.Record.Versions) > 0 {
		unit, err := place.Select()
		if err != nil {
			return usageError(stderr, "lint: "+err.Error())
		}
		options.Root, options.Src, options.Tables = place.Up, unit.Src(), unit.Tables()
		options.Config = unit.Path("config")
	}
	report, err := textlint.Tree(options)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "lint: %v\n", err)
		return 1
	}
	switch {
	case report.Files == 0:
		_, _ = fmt.Fprintln(stdout, "FAIL no source file was found: nothing was checked")
		return 1
	case len(report.Problems) > 0:
		_, _ = fmt.Fprintf(stdout, "FAIL %d places break a rule; first: %s\n", len(report.Problems), report.Problems[0])
		for _, p := range report.Problems[1:] {
			_, _ = fmt.Fprintf(stdout, "  %s\n", p)
		}
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "PASS the rules for the text: %d files. Nothing was compiled or compared\n", report.Files)
	return 0
}
