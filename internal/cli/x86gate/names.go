package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/settings"
	"reddington/internal/tools/headers"
)

// runName gives a function a guessed name, or lists the names given. The definition takes the name, and a marker above it
// keeps the address name with the source of the name and how sure it is (see headers.Name). The gate measures every
// function of the source before and after, and the source is put back when an answer changes.
func runName(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fl := flag.NewFlagSet("reddington-x86gate name", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	c := addCommon(fl)
	list := c.set.Bool(settings.X86NameList)
	folder := c.set.String(settings.X86Src)
	source := c.set.String(settings.X86NameSource)
	as := c.set.String(settings.X86NameAs)
	from := c.set.String(settings.X86NameFrom)
	confidence := c.set.String(settings.X86NameConfidence)
	address := c.set.String(settings.X86NameAddress)
	flagsFile := c.set.String(settings.X86FlagsFile)
	fail := func(err error) int { return usageError(stderr, "name: "+err.Error()) }
	// A list needs no target and no compiler, so its arguments are read on their own.
	if err := c.set.Parse(args); err != nil {
		return fail(err)
	}
	if *folder == "" {
		*folder = "src"
	}
	if *list {
		if err := listNames(*folder, stdout); err != nil {
			return fail(err)
		}
		return 0
	}
	for _, need := range []struct{ flag, value string }{{"--source", *source}, {"--as", *as}, {"--from", *from},
		{"--confidence", *confidence}} {
		if need.value == "" {
			return fail(errors.New(need.flag + " is required, or --list"))
		}
	}
	if err := placeGate(c); err != nil {
		return fail(err)
	}
	if fl.NArg() != 0 {
		return fail(fmt.Errorf("unexpected argument %q", fl.Arg(0)))
	}
	if *c.target == "" || *c.compilerDir == "" {
		return fail(errors.New("--target and --compiler-dir are required: the gate checks the renamed source"))
	}
	cfg, functions, err := c.loadForSources(stderr, *flagsFile)
	if err != nil {
		return fail(err)
	}
	path := filepath.ToSlash(filepath.Clean(*source))
	prior, err := os.ReadFile(path) //nolint:gosec // G304: a source the person names
	if err != nil {
		return fail(err)
	}
	va, err := namedAddress(string(prior), *address)
	if err != nil {
		return fail(err)
	}
	name := headers.Name{VA: va, Name: *as, Source: *from, Confidence: *confidence}
	text, err := headers.Rename(string(prior), name)
	if err != nil {
		return fail(err)
	}
	if err := nameIsFree(*folder, path, text, name); err != nil {
		return fail(err)
	}
	var entries []gate.Function
	renamed := false
	for _, fn := range functions {
		if sameFile(fn.Source, path) {
			entries = append(entries, fn)
			renamed = renamed || fn.Address == va
		}
	}
	if !renamed {
		return fail(fmt.Errorf("the function list has no function 0x%08x of %s, so the gate cannot check it (an open "+
			"function is in the open list: --functions .reddington/open.toml)", va, path))
	}
	// The list still has the old name, also inside a clean-up routine's symbol.
	old := headers.Placeholder(va)
	if had, ok, err := headers.NameOf(string(prior), va); err == nil && ok {
		old = had.Name
	}
	measure := func(text []byte, now string) []*attempt {
		out := make([]*attempt, len(entries))
		for i, fn := range entries {
			symbol := fn.Symbol
			if now != "" {
				symbol = headers.ReplaceName(symbol, old, now)
			}
			fn.Source, fn.Symbol = path, symbolOf(string(text), fn.Address, symbol)
			out[i] = &attempt{path: path, text: text, fn: fn, listed: path}
		}
		gateAttempts(context.Background(), cfg, out, 1, runner)
		return out
	}
	before := measure(prior, "")
	for _, a := range before {
		if a.res.Err != nil {
			return fail(fmt.Errorf("the gate cannot measure %s as it is, so a rename cannot be checked: %s", a.fn.Name, a.says()))
		}
	}
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a source
		return fail(err)
	}
	for i, a := range measure([]byte(text), name.Name) {
		if !sameAnswer(before[i], a) {
			if err := os.WriteFile(path, prior, 0o644); err != nil { //nolint:gosec // G306: a source
				return fail(err)
			}
			_, _ = fmt.Fprintf(stdout, "%s left as it was: the gate answers otherwise for %s with the new name: %s\n", path,
				a.fn.Name, a.says())
			return 1
		}
	}
	_, _ = fmt.Fprintf(stdout, "0x%08x %s -> %s (src: %s, %s) in %s: the gate answers as before\n", va, headers.Placeholder(va),
		name.Name, name.Source, name.Confidence, path)
	_, _ = fmt.Fprintln(stdout, "Write the function list again (reddington tools function-list, or open for an open function), so that it names it")
	return 0
}

// sameAnswer reports whether the gate measured a function the same before and after.
func sameAnswer(before, after *attempt) bool {
	if after.res.Err != nil || before.matches() != after.matches() || before.res.Verdict.Same != after.res.Verdict.Same {
		return false
	}
	a, b := before.distance(), after.distance()
	return (a == nil && b == nil) || (a != nil && b != nil && *a == *b)
}

// symbolOf is the symbol a source's function is found by, given the one the function list has. A source with a guessed
// name is found by that name, and a draft that still spells the address name is found by it when the list already has
// the guessed name. A symbol that is no identifier, as a compiler's decorated name, is kept.
func symbolOf(text string, va uint32, listed string) string {
	placeholder := headers.Placeholder(va)
	if listed != "" && listed != placeholder && headers.CheckName(listed) != nil {
		return listed
	}
	if n, ok, err := headers.NameOf(text, va); err == nil && ok {
		return n.Name
	}
	if listed != "" && !strings.Contains(text, listed) && strings.Contains(text, placeholder) {
		return placeholder
	}
	return listed
}

// namedAddress is the address of the function to name: the one given, which a header of the source must have, else that of
// the source's only header.
func namedAddress(text, given string) (uint32, error) {
	var found []uint32
	for _, line := range headers.Lines(text) {
		if h := headers.Parse(line); h != nil {
			found = append(found, h.VA)
		}
	}
	if given == "" {
		if len(found) != 1 {
			return 0, fmt.Errorf("the source has %d function headers, so --address says which to name (a 16-bit program "+
				"is not named this way)", len(found))
		}
		return found[0], nil
	}
	va, err := strconv.ParseUint(given, 0, 32)
	if err != nil {
		return 0, fmt.Errorf("--address %q is not a 32-bit number", given)
	}
	for _, at := range found {
		if at == uint32(va) {
			return at, nil
		}
	}
	return 0, fmt.Errorf("the source has no function header at 0x%08x", va)
}

// eachSource reads every source under folder.
func eachSource(folder string, visit func(path, text string) error) error {
	return filepath.WalkDir(folder, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !headers.IsSource(path) {
			return err
		}
		text, err := headers.ReadText(path)
		if err != nil {
			return err
		}
		return visit(filepath.ToSlash(path), text)
	})
}

// eachName reads the guessed names of every source under folder.
func eachName(folder string, visit func(path string, n headers.Name) error) error {
	return eachSource(folder, func(path, text string) error {
		names, err := headers.Names(text)
		if err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		for _, n := range names {
			if err := visit(path, n); err != nil {
				return err
			}
		}
		return nil
	})
}

// nameIsFree refuses a name that another function of the sources has: one named so by a marker, or one another source
// defines at its top level as a member of the same class, or as no member. renamed is the text of the source at own as it
// will be written.
func nameIsFree(folder, own, renamed string, name headers.Name) error {
	err := eachName(folder, func(path string, n headers.Name) error {
		if n.Name == name.Name && n.VA != name.VA {
			return fmt.Errorf("%s already names 0x%08x %s", path, n.VA, n.Name)
		}
		return nil
	})
	if err == nil {
		classes := headers.Classes(renamed, name.Name)
		err = eachSource(folder, func(path, text string) error {
			if sameFile(path, own) {
				return nil
			}
			for _, class := range headers.Classes(text, name.Name) {
				if slices.Contains(classes, class) {
					return fmt.Errorf("%s already defines %s", path, name.Name)
				}
			}
			return nil
		})
	}
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

// listNames prints every guessed name of the sources, in path order.
func listNames(folder string, stdout io.Writer) error {
	count := 0
	err := eachName(folder, func(path string, n headers.Name) error {
		count++
		_, _ = fmt.Fprintf(stdout, "0x%08x %s (src: %s, %s) %s\n", n.VA, n.Name, n.Source, n.Confidence, path)
		return nil
	})
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(stdout, "%d guessed names\n", count)
	return nil
}
