// Command reddington-x86gate decides whether one candidate source reproduces one function of an x86 Windows program: a
// 32-bit PE executable, or a 16-bit Windows (NE) program whose functions are named by segment:offset. It is the verify
// command of an x86 project.
//
// Exit codes: 0 same bytes, 1 different bytes, 2 the compile failed or the source was refused, 3 bad arguments or an
// unreadable file. It prints one line.
//
// The first argument may also be a subcommand: regress checks every function of a list, and stitch writes the compiled
// bytes of a list into a copy of the target image, and scaffold writes a new decompilation repository for a target. See
// docs/X86-GATE.md.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/gate"
)

// defaultFlagsFile is the switch override the flags generator writes in the scratch tree.
const defaultFlagsFile = ".reddington/flags"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, gate.ExecRunner{}))
}

func run(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	if len(args) > 0 {
		switch args[0] {
		case "regress":
			return runRegress(args[1:], stdout, stderr, runner)
		case "stitch":
			return runStitch(args[1:], stdout, stderr, runner)
		case "scaffold":
			return runScaffold(args[1:], stdout, stderr)
		case "map":
			return runMap(args[1:], stdout, stderr)
		case "survey":
			return runSurvey(args[1:], stdout, stderr)
		case "libmap":
			return runLibmap(args[1:], stdout, stderr)
		case "census":
			return runCensus(args[1:], stdout, stderr)
		case "twins":
			return runTwins(args[1:], stdout, stderr)
		case "similar":
			return runSimilar(args[1:], stdout, stderr)
		case "seeds":
			return runSeeds(args[1:], stdout, stderr)
		case "rounds":
			return runRounds(args[1:], stdout, stderr, runner)
		case "typeinfo":
			return runTypeinfo(args[1:], stdout, stderr)
		}
	}
	return runSingle(args, stdout, stderr, runner)
}

// common holds the flags every mode shares: the target, the function list, the compiler and the symbol sources.
type common struct {
	target, functions, compilerDir, runnerMode, objFormat, compiler *string
	compilerProgram, symbolsFile, functionsSHA, symbolsSHA          *string
	maxMasked                                                       *int
	strictPaths, fromNames, fromHeader                              *bool
	includeDirs, importLibs                                         *stringList
}

// stringList is a flag that can be given more than once and keeps its values in order.
type stringList []string

func (l *stringList) String() string { return strings.Join(*l, ",") }

// Set appends one value.
func (l *stringList) Set(v string) error {
	*l = append(*l, v)
	return nil
}

func addCommon(fs *flag.FlagSet) *common {
	includes := &stringList{}
	fs.Var(includes, "include-dir", "a project include directory, relative to the working tree and inside it; repeat for several")
	importLibs := &stringList{}
	fs.Var(importLibs, "import-lib", "an import library (such as LIBW.LIB) that names a 16-bit program's calls into other modules; "+
		"repeat for several")
	return &common{
		includeDirs: includes,
		importLibs:  importLibs,
		target:      fs.String("target", "", "path of the target PE executable"),
		functions:   fs.String("functions", ".reddington/functions.toml", "path of the function list"),
		compilerDir: fs.String("compiler-dir", "", "root of the unpacked compiler"),
		compilerProgram: fs.String("compiler-program", "", "the program that runs the compiler, original or an Anachron-R -r "+
			"build; empty takes REDDINGTON_COMPILER_<PROFILE>, then the profile's programs under --compiler-dir"),
		runnerMode: fs.String("runner", "native", "native or wine"),
		objFormat:  fs.String("obj-format", "", "omf (Borland, the default) or coff (MSVC); a --compiler profile implies it"),
		compiler: fs.String("compiler", "", "compiler profile, for example msvc-7.1; checked once against the target's Rich header. "+
			"Empty runs the default profile of --obj-format"),
		maxMasked:    fs.Int("max-masked", 0, "how many fixup-covered bytes a SAME may contain"),
		functionsSHA: fs.String("functions-sha256", "", "pinned SHA-256 of the function list; a different file is refused"),
		symbolsSHA:   fs.String("symbols-sha256", "", "pinned SHA-256 of the symbol map; a different file is refused"),
		strictPaths:  fs.Bool("strict-paths", false, "require the function list and symbol map to be outside the working directory"),
		fromHeader:   fs.Bool("flags-from-header", false, "take the switch set from the source header (flags=) instead of the function list"),
		fromNames:    fs.Bool("symbols-from-names", false, "resolve fixup targets named fn_XXXXXXXX or g_XXXXXXXX to that address"),
		symbolsFile: fs.String("symbols", "", "symbol map used to resolve calls and globals: TOML of names and addresses, "+
			"or a 16-bit program's .SYM file"),
	}
}

// namedFlag is a string flag that must be set, with the name to report when it is not.
type namedFlag struct {
	name  string
	value *string
}

// parse reads the flags and checks the arguments every mode needs. extraRequired are further flags that must be set.
func parse(fs *flag.FlagSet, args []string, c *common, extraRequired ...namedFlag) error {
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	required := append([]namedFlag{{"--target", c.target}, {"--compiler-dir", c.compilerDir}}, extraRequired...)
	for _, req := range required {
		if *req.value == "" {
			return errors.New(req.name + " is required")
		}
	}
	if *c.symbolsFile == "" && *c.symbolsSHA != "" {
		return errors.New("--symbols-sha256 needs --symbols")
	}
	return nil
}

// load applies the path rule and the pins, then reads the function list and the symbol map. A named --compiler profile is
// checked once against the target here, and its line goes to stderr; a profile the target contradicts is an error. The
// Config it returns has no Function set.
func (c *common) load(stderr io.Writer) (gate.Config, []gate.Function, error) {
	if *c.strictPaths {
		for _, f := range append([]string{*c.functions, *c.symbolsFile}, *c.importLibs...) {
			if f == "" {
				continue
			}
			if err := gate.RequireOutsideTree(f); err != nil {
				return gate.Config{}, nil, err
			}
		}
	}
	list, err := gate.LoadFunctions(*c.functions, *c.functionsSHA)
	if err != nil {
		return gate.Config{}, nil, err
	}
	cfg := gate.Config{
		Target: *c.target, CompilerDir: *c.compilerDir, CompilerProgram: *c.compilerProgram,
		Runner: *c.runnerMode, ObjFormat: *c.objFormat, Compiler: *c.compiler, MaxMasked: *c.maxMasked,
		SymbolsFromNames: *c.fromNames, FlagsFromHeader: *c.fromHeader, IncludeDirs: []string(*c.includeDirs),
	}
	if cfg.Compiler != "" {
		ev, err := gate.CheckEvidence(cfg.Target, cfg.Compiler, cfg.ObjFormat)
		if err != nil {
			return gate.Config{}, nil, err
		}
		_, _ = fmt.Fprintln(stderr, "NOTE "+ev.Line)
	}
	switch {
	case *c.symbolsFile == "":
	case strings.EqualFold(filepath.Ext(*c.symbolsFile), ".sym"): // a 16-bit program's MAPSYM file
		if cfg.Symbols, err = gate.LoadMapSym(*c.symbolsFile, *c.symbolsSHA); err != nil {
			return gate.Config{}, nil, err
		}
	default:
		if cfg.Symbols, err = gate.LoadSymbols(*c.symbolsFile, *c.symbolsSHA); err != nil {
			return gate.Config{}, nil, err
		}
		if err := gate.ValidateSymbolsInImage(*c.target, cfg.Symbols); err != nil {
			return gate.Config{}, nil, err
		}
	}
	if len(*c.importLibs) > 0 {
		if cfg.Imports, err = gate.LoadImportLibs(*c.importLibs); err != nil {
			return gate.Config{}, nil, err
		}
	}
	return cfg, list, nil
}

func runSingle(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	function := fs.String("function", "", "name of the entry in the function list")
	flagsFile := fs.String("flags-file", defaultFlagsFile, "switch override file, used when it exists")
	if err := parse(fs, args, c, namedFlag{"--function", function}); err != nil {
		return usageError(stderr, err.Error())
	}
	cfg, list, err := c.load(stderr)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	fn, err := gate.FindFunction(list, *function)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	cfg.Function = fn
	if raw, err := os.ReadFile(*flagsFile); err == nil {
		text := strings.TrimSpace(string(raw))
		cfg.Flags = &text
	} else if !errors.Is(err, os.ErrNotExist) {
		return usageError(stderr, "read switch override: "+err.Error())
	}

	verdict, err := gate.Check(context.Background(), cfg, runner)
	var compileErr *gate.CompileError
	var refused *gate.RefusedError
	switch {
	case errors.As(err, &compileErr), errors.As(err, &refused):
		_, _ = fmt.Fprintln(stdout, "COMPILE-FAILED "+oneLine(err.Error()))
		return 2
	case err != nil:
		return usageError(stderr, err.Error())
	case verdict.Same:
		_, _ = fmt.Fprintln(stdout, "SAME "+verdict.Reason)
		return 0
	}
	line := "DIFFERENT " + oneLine(verdict.Reason)
	if verdict.Distance != nil {
		line += "; DISTANCE " + verdict.Distance.String()
	}
	_, _ = fmt.Fprintln(stdout, line)
	return 1
}

// usageError prints one line to stderr and returns exit code 3.
func usageError(stderr io.Writer, msg string) int {
	_, _ = fmt.Fprintln(stderr, "ERROR "+oneLine(msg))
	return 3
}

// oneLine folds a message to a single line of bounded length.
func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}
