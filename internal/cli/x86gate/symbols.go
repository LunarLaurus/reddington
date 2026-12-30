package x86gate

import (
	"context"
	"crypto/sha256"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sync"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/symbolmap"
	"reddington/internal/settings"
	"reddington/internal/tools/functionlist"
)

// runSymbols writes a project's symbol file: every function of the list is checked with no symbol file, and the address
// the target implies for each unknown name is kept when the function's own bytes are equal (see symbolmap.Derive). With
// --verify-format it checks an existing file as text, needs no program, and prints its SHA-256.
//
// Exit codes: 0 written or well formed; 1 a function was skipped or a name left out (the file is written with the rest),
// or the file is malformed; 2 a file cannot be read or written; 3 bad arguments.
func runSymbols(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate symbols", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	out := c.set.String(settings.X86Out.WithDefault(filepath.Join(".reddington", "symbols.toml")))
	verify := c.set.Bool(settings.X86VerifyFormat)
	jobs := c.set.Int(settings.X86Jobs)
	src := c.set.String(settings.X86Src.WithDefault("src"))
	if err := c.set.Parse(args); err != nil {
		return usageError(stderr, "symbols: "+err.Error())
	}
	if fs.NArg() != 0 {
		return usageError(stderr, fmt.Sprintf("symbols: unexpected argument %q", fs.Arg(0)))
	}
	// A path the person gave is read from where they stand; the sources and the file written are the program's own.
	given := []*string{c.target, c.compilerDir}
	for key, p := range map[string]*string{settings.X86Out.Key: out, settings.X86Src.Key: src} {
		if c.set.Source(key) != "default" {
			given = append(given, p)
		}
	}
	for i := range *c.importLibs {
		given = append(given, &(*c.importLibs)[i])
	}
	unit, leave, err := enterTop(given...)
	if err != nil {
		return usageError(stderr, "symbols: "+err.Error())
	}
	defer leave()
	if unit != nil {
		if c.set.Source(settings.X86Out.Key) == "default" {
			*out = filepath.FromSlash(unit.List("symbols.toml"))
		}
		if c.set.Source(settings.X86Src.Key) == "default" {
			*src = filepath.FromSlash(unit.Src())
		}
	}
	if *verify {
		return verifySymbols(*out, stdout, stderr)
	}
	if *c.target == "" || *c.compilerDir == "" {
		return usageError(stderr, "symbols: --target and --compiler-dir are required")
	}
	// The functions are those of the source headers, not of a list: a function two files hold names things in both.
	listFile, cleanup, err := headerList(*src)
	if err != nil {
		return usageError(stderr, "symbols: "+err.Error())
	}
	defer cleanup()
	// The file being written is not an input, whatever the environment names.
	*c.functions, *c.functionsSHA, *c.symbolsFile, *c.symbolsSHA = listFile, "", "", ""
	cfg, list, err := c.load(stderr)
	if err != nil {
		return usageError(stderr, "symbols: "+err.Error())
	}
	if len(list) == 0 {
		return usageError(stderr, "symbols: no source header declares a size and switches")
	}
	// A name that is not known yet is masked, however many there are; a byte that differs still differs.
	cfg.MovedBlocks, cfg.MaxMasked = false, math.MaxInt32

	found := make([]*symbolmap.Found, len(list))
	skipped := make([]string, len(list))
	slots := make(chan struct{}, max(1, min(*jobs, gate.MaxJobs)))
	var wg sync.WaitGroup
	for i, fn := range list {
		wg.Add(1)
		slots <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-slots }()
			symbols, err := symbolmap.Derive(func(known map[string]uint32) (symbolmap.Step, error) {
				one := cfg
				// Each check has its own collector: the collector is not safe for two checks at once.
				one.Function, one.Symbols, one.Suggestions = fn, known, &gate.Suggestions{Derive: true}
				v, err := gate.Check(context.Background(), one, runner)
				if err != nil {
					return symbolmap.Step{}, err
				}
				names, conflicts := one.Suggestions.Found()
				return symbolmap.Step{Same: v.Same, Reason: v.Reason, Found: names, Conflicts: conflicts}, nil
			})
			if err != nil {
				skipped[i] = fmt.Sprintf("skipped %s: %s", fn.Name, oneLine(err.Error()))
				return
			}
			found[i] = &symbolmap.Found{Source: fn.Name, Symbols: symbols}
		}()
	}
	wg.Wait()

	var all []symbolmap.Found
	for _, f := range found {
		if f != nil {
			all = append(all, *f)
		}
	}
	symbols, conflicts := symbolmap.Merge(all)
	if err := os.MkdirAll(filepath.Dir(*out), 0o750); err != nil {
		_, _ = fmt.Fprintf(stderr, "symbols: %v\n", err)
		return 2
	}
	if err := os.WriteFile(*out, symbolmap.Build(symbols), 0o644); err != nil { //nolint:gosec // G306: a repository file
		_, _ = fmt.Fprintf(stderr, "symbols: %v\n", err)
		return 2
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s: %d symbols from %d of %d functions\n", *out, len(symbols), len(all), len(list))
	skipped = slices.DeleteFunc(skipped, func(s string) bool { return s == "" })
	for _, line := range skipped {
		_, _ = fmt.Fprintln(stderr, line)
	}
	for _, line := range conflicts {
		_, _ = fmt.Fprintln(stderr, "left out "+line)
	}
	if len(skipped) > 0 || len(conflicts) > 0 {
		return 1
	}
	return 0
}

// headerList writes the list of every function the headers under src declare to a temporary file outside the tree.
func headerList(src string) (path string, cleanup func(), err error) {
	items, err := functionlist.Every(src)
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "symbols")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	path = filepath.Join(dir, "functions.toml")
	if err := os.WriteFile(path, []byte(functionlist.Build(items)), 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return path, cleanup, nil
}

// verifySymbols checks the text of a symbol file and prints its SHA-256, the value a project pins.
func verifySymbols(path string, stdout, stderr io.Writer) int {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the file the person named
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "symbols: %v\n", err)
		return 2
	}
	problems := symbolmap.VerifyFormat(string(raw))
	for _, p := range problems {
		_, _ = fmt.Fprintf(stderr, "symbols: %s: %s\n", filepath.Base(path), p)
	}
	if len(problems) > 0 {
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "%x\n", sha256.Sum256(raw))
	return 0
}
