package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/settings"
	"reddington/internal/tools/headers"
)

// namesSymbol finds a line that names a function's symbol, in either spelling the function list reads.
var namesSymbol = regexp.MustCompile(`(?m)^// (?:SYMBOL: |symbol=)`)

// runCleanups adds the clean-up routines of exception frames to the sources that hold their parents. The compiler writes
// them by itself, so a parent that is right brings them with it: each is found in the target through the parent's unwind
// table, gated as "<symbol>|cleanup:N", and headed in the parent's source only when the gate says SAME.
func runCleanups(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fl := flag.NewFlagSet("reddington-x86gate cleanups", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	c := addCommon(fl)
	candidates := c.set.List(settings.X86Candidate)
	flagsFile := c.set.String(settings.X86FlagsFile)
	fail := func(err error) int { return usageError(stderr, "cleanups: "+err.Error()) }
	if err := parse(fl, args, c); err != nil {
		return fail(err)
	}
	if len(*candidates) == 0 {
		return fail(errors.New("--candidate is required"))
	}
	paths, err := sourcesOf(*candidates)
	if err != nil {
		return fail(err)
	}
	cfg, list, err := c.loadForSources(stderr, *flagsFile)
	if err != nil {
		return fail(err)
	}
	// Every header of every source named, so that a routine already headed anywhere among them is not headed twice.
	headed := map[uint32]bool{}
	sources := make([]*attempt, 0, len(paths))
	for _, path := range paths {
		a := readAttempt(list, path)
		for _, h := range gate.HeaderLines(a.text) {
			headed[h.Address] = true
		}
		sources = append(sources, a)
	}
	added, files := 0, 0
	for _, a := range sources {
		// Only a matched parent brings its routines with it, and an open source with more than one header is one that keep
		// would no longer replace.
		if !a.ready() || a.state != "MATCH" {
			continue
		}
		fn := a.fn
		fn.Size, fn.Gap = a.size(), 0
		if fn.Size == 0 {
			continue
		}
		routines, err := gate.FrameRoutines(cfg.Target, fn)
		if err != nil {
			_, _ = fmt.Fprintf(stdout, "%s: %s\n", a.path, oneLine(err.Error()))
			continue
		}
		missing := false
		for _, r := range routines {
			missing = missing || !headed[r.Address]
		}
		if !missing {
			continue
		}
		one := cfg
		one.Function = fn
		parent, err := gate.Parent(context.Background(), one, runner)
		if err != nil {
			_, _ = fmt.Fprintf(stdout, "%s: %s\n", a.path, oneLine(err.Error()))
			continue
		}
		// The headers written name the switches the routines were compiled with: the override file's, else the source's.
		switches := switchesOf(cfg, a, fn)
		var heads []string
		for i, r := range routines {
			if headed[r.Address] {
				continue
			}
			symbol := parent + "|cleanup:" + strconv.Itoa(i)
			one.Function = fn
			one.Function.Address, one.Function.AddressText = r.Address, fmt.Sprintf("0x%08x", r.Address)
			one.Function.Size, one.Function.Symbol = r.Size, symbol
			v, err := gate.Check(context.Background(), one, runner)
			if err != nil || !v.Same || v.Masked != 0 {
				continue
			}
			heads = append(heads, fmt.Sprintf("// 0x%08x MATCH flags=%s size=%d", r.Address, switches, r.Size),
				"// SYMBOL: "+symbol)
			headed[r.Address] = true
		}
		if len(heads) == 0 {
			continue
		}
		text := withRoutines(string(a.text), parent, heads)
		if err := os.WriteFile(a.path, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a source
			return fail(err)
		}
		added, files = added+len(heads)/2, files+1
		_, _ = fmt.Fprintf(stdout, "%s: %d added\n", a.path, len(heads)/2)
	}
	_, _ = fmt.Fprintf(stdout, "%d clean-up routines added to %d sources\n", added, files)
	return 0
}

// switchesOf are the switches the gate compiles the source with, in its own order of preference: the override file's,
// else the source header's, else the list's.
func switchesOf(cfg gate.Config, a *attempt, fn gate.Function) string {
	if cfg.Flags != nil {
		return *cfg.Flags
	}
	if set, found, err := gate.HeaderFlagsFor(a.text, cfg.Compiler, cfg.ObjFormat); err == nil && found {
		return set
	}
	return fn.Flags
}

// withRoutines puts the routines' headers behind the parent's own block of comments, after a blank line: the gate reads
// size= and flags= from the first block alone and refuses a second one there. The parent's symbol is named in its own
// block when the source does not name it yet, so that a function list pairs each header with its own symbol. The line
// ends of the source are kept.
func withRoutines(text, parent string, heads []string) string {
	eol := "\n"
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	end := 1
	// A guessed name's marker stays on its definition, so the routines go in front of it.
	for end < len(lines) && strings.HasPrefix(lines[end], "//") && !headers.IsMarker(lines[end]) {
		end++
	}
	out := []string{lines[0]}
	if !namesSymbol.MatchString(strings.Join(lines[:end], "\n")) {
		out = append(out, "// SYMBOL: "+parent)
	}
	out = append(out, lines[1:end]...)
	out = append(out, "")
	out = append(out, heads...)
	return strings.Join(append(out, lines[end:]...), eol)
}
