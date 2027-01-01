// Package x86gate is the x86 gate and its tools. As a command it decides whether one candidate source reproduces one
// function of an x86 Windows program: a 32-bit PE executable, or a 16-bit Windows (NE) program whose functions are
// named by segment:offset. It is the verify command of an x86 project.
//
// Exit codes: 0 same bytes, 1 different bytes, 2 the compile failed or the source was refused, 3 bad arguments or an
// unreadable file, 4 SAME-MOVED (with --moved-blocks: the same instructions, with blocks that lie elsewhere; never a
// match). It prints one line.
//
// The first argument may also be a subcommand: regress checks every function of a list, and stitch writes the compiled
// bytes of a list into a copy of the target image, scaffold writes a new decompilation repository for a target, and
// open writes the list of functions still to match. See docs/X86-GATE.md.
package x86gate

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
	"reddington/internal/cliargs"
	"reddington/internal/settings"
)

// Program is the name the help uses; the one binary sets "reddington x86gate" here.
var Program = "reddington-x86gate"

func run(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	// A command may move to the repository's top; go back for a caller that lives on.
	if wd, err := os.Getwd(); err == nil {
		defer func() { _ = os.Chdir(wd) }()
	}
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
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
		case "identify":
			return runIdentify(args[1:], stdout, stderr)
		case "survey":
			return runSurvey(args[1:], stdout, stderr)
		case "libmap":
			return runLibmatch(args[1:], stdout, stderr) // the 16-bit mode of libmatch
		case "libmatch":
			return runLibmatch(args[1:], stdout, stderr)
		case "census":
			return runCensus(args[1:], stdout, stderr)
		case "asm16":
			return runAsm16(args[1:], stdout, stderr)
		case "twins":
			return runTwins(args[1:], stdout, stderr)
		case "basedon":
			return runBasedon(args[1:], stdout, stderr)
		case "similar":
			return runSimilar(args[1:], stdout, stderr)
		case "seeds":
			return runSeeds(args[1:], stdout, stderr)
		case "rounds":
			return runRounds(args[1:], stdout, stderr, runner)
		case "asm":
			return runAsm(args[1:], stdout, stderr)
		case "draft":
			return runDraft(args[1:], stdout, stderr)
		case "nearmiss":
			return runNearmiss(args[1:], stdout, stderr)
		case "adopt":
			return runAdopt(args[1:], stdout, stderr)
		case "port":
			return runPort(args[1:], stdout, stderr, runner)
		case "search":
			return runSearch(args[1:], stdout, stderr, runner)
		case "unjump":
			return runUnjump(args[1:], stdout, stderr)
		case "cleanups":
			return runCleanups(args[1:], stdout, stderr, runner)
		case "name":
			return runName(args[1:], stdout, stderr, runner)
		case "keep":
			return runKeep(args[1:], stdout, stderr, runner)
		case "shapes":
			return runShapes(args[1:], stdout, stderr)
		case "sweep":
			return runSweep(args[1:], stdout, stderr, runner)
		case "score":
			return runScore(args[1:], stdout, stderr, runner)
		case "diff":
			return runDiff(args[1:], stdout, stderr, runner)
		case "open":
			return runOpen(args[1:], stdout, stderr)
		case "destructors":
			return runDestructors(args[1:], stdout, stderr, runner)
		case "tables":
			return runTables(args[1:], stdout, stderr)
		case "lint":
			return runLint(args[1:], stdout, stderr)
		case "relink":
			return runRelink(args[1:], stdout, stderr, runner)
		case "disasm":
			return runDisasm(args[1:], stdout, stderr)
		case "switches":
			return runSwitches(args[1:], stdout, stderr, runner)
		case "symbols":
			return runSymbols(args[1:], stdout, stderr, runner)
		case "typeinfo":
			return runTypeinfo(args[1:], stdout, stderr)
		case "classes":
			return runClasses(args[1:], stdout, stderr)
		}
	}
	return runSingle(args, stdout, stderr, runner)
}

// common holds the settings every mode shares: the target, the function list, the compiler and the symbol sources.
type common struct {
	set                                                             *settings.Set
	target, functions, compilerDir, runnerMode, objFormat, compiler *string
	compilerProgram, compilerKind, symbolsFile                      *string
	functionsSHA, symbolsSHA                                        *string
	maxMasked                                                       *int
	strictPaths, fromNames, fromHeader, movedBlocks, suggestSymbols *bool
	includeDirs, importLibs, importDefs                             *[]string
	// solved and donors are the list flags of port and rounds that name files; nil in the other commands.
	solved, donors *[]string
	// paths are the string flags that name a file or folder, by setting key.
	paths map[string]*string
}

// pathFlag declares a flag that names a file or folder, so that placeGate reads it from where the person stands.
func (c *common) pathFlag(spec settings.Spec) *string {
	p := c.set.String(spec)
	c.paths[spec.Key] = p
	return p
}

// addCommon declares the shared settings on fs. The caller adds its own and calls parse.
func addCommon(fs *flag.FlagSet) *common {
	set := settings.New(fs, settings.ProcessEnv)
	c := &common{
		set:             set,
		includeDirs:     set.List(settings.X86IncludeDirs),
		importLibs:      set.List(settings.X86ImportLibs),
		importDefs:      set.List(settings.X86ImportDefs),
		target:          set.String(settings.X86Target),
		functions:       set.String(settings.X86Functions),
		compilerDir:     set.String(settings.X86CompilerDir),
		compilerProgram: set.String(settings.X86CompilerProgram),
		compilerKind:    set.String(settings.X86CompilerKind),
		runnerMode:      set.String(settings.X86Runner),
		objFormat:       set.String(settings.X86ObjFormat),
		compiler:        set.String(settings.X86Compiler),
		maxMasked:       set.Int(settings.X86MaxMasked),
		functionsSHA:    set.String(settings.X86FunctionsSHA),
		symbolsSHA:      set.String(settings.X86SymbolsSHA),
		strictPaths:     set.Bool(settings.X86StrictPaths),
		fromHeader:      set.Bool(settings.X86FlagsFromHeader),
		fromNames:       set.Bool(settings.X86SymbolsFromNames),
		movedBlocks:     set.Bool(settings.X86MovedBlocks),
		suggestSymbols:  set.Bool(settings.X86SuggestSymbols),
		symbolsFile:     set.String(settings.X86SymbolsFile),
	}
	c.paths = map[string]*string{settings.X86Target.Key: c.target, settings.X86Functions.Key: c.functions,
		settings.X86CompilerDir.Key: c.compilerDir, settings.X86SymbolsFile.Key: c.symbolsFile}
	return c
}

// namedFlag is a string flag that must be set, with the name to report when it is not.
type namedFlag struct {
	name  string
	value *string
}

// parse reads the flags and checks the arguments every mode needs. extraRequired are further flags that must be set.
func parse(fs *flag.FlagSet, args []string, c *common, extraRequired ...namedFlag) error {
	if err := c.set.Parse(args); err != nil {
		return err
	}
	if err := placeGate(c); err != nil {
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
		for _, f := range append(append([]string{*c.functions, *c.symbolsFile}, *c.importLibs...), *c.importDefs...) {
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
		Target: *c.target, CompilerDir: *c.compilerDir, CompilerProgram: *c.compilerProgram, CompilerKind: *c.compilerKind,
		Runner: *c.runnerMode, ObjFormat: *c.objFormat, Compiler: *c.compiler, MaxMasked: *c.maxMasked,
		SymbolsFromNames: *c.fromNames, FlagsFromHeader: *c.fromHeader, IncludeDirs: []string(*c.includeDirs),
		MovedBlocks: *c.movedBlocks, Functions: list,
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
	if len(*c.importDefs) > 0 {
		if cfg.ImportNames, err = gate.LoadImportDefs(*c.importDefs, *c.target); err != nil {
			return gate.Config{}, nil, err
		}
	}
	return cfg, list, nil
}

func runSingle(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	function := c.set.String(settings.X86Function)
	flagsFile := c.pathFlag(settings.X86FlagsFile)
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

	if *c.suggestSymbols {
		cfg.Suggestions = &gate.Suggestions{}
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
	case verdict.Moved:
		_, _ = fmt.Fprintln(stdout, "SAME-MOVED "+verdict.Reason)
		return exitMoved
	}
	line := "DIFFERENT " + oneLine(verdict.Reason)
	if verdict.Distance != nil {
		line += "; DISTANCE " + verdict.Distance.String()
	}
	_, _ = fmt.Fprintln(stdout, line)
	for _, suggestion := range cfg.Suggestions.Lines() {
		_, _ = fmt.Fprintln(stdout, suggestion)
	}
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

// Main runs one command of the x86 gate and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, gate.ExecRunner{})
}
