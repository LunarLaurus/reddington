// Package mipsgate is the MIPS gate as a command: it decides whether one candidate source reproduces one function of a
// PlayStation 2 executable or a Nintendo 64 ROM, or checks every function of a list with "regress".
//
// Exit codes: 0 same bytes, 1 different bytes, 2 the compile failed or the source was refused, 3 bad arguments or an
// unreadable file. See docs/MIPS-GATE.md.
package mipsgate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"reddington/internal/adapters/mips/gate"
	"reddington/internal/cliargs"
)

// Program is the name the help uses; the one binary sets "reddington mipsgate" here.
var Program = "reddington-mipsgate"

// Main runs one command of the MIPS gate and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	return run(args, stdout, stderr, gate.ExecRunner{})
}

func run(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
	if len(args) > 0 && args[0] == "regress" {
		return runRegress(args[1:], stdout, stderr, runner)
	}
	return runSingle(args, stdout, stderr, runner)
}

func helpTable() cliargs.HelpTable {
	single := cliargs.Command(Program+" --target FILE --functions LIST --function NAME --compiler ID --compiler-dir DIR [flags]",
		"Decide whether one source reproduces one function: 0 same, 1 different, 2 not compiled or refused, 3 bad\n"+
			"arguments.",
		func() { runSingle(nil, io.Discard, io.Discard, nil) })
	return cliargs.HelpTable{
		Usage: func(w io.Writer) {
			single(w)
			_, _ = fmt.Fprint(w, "\nCommands (\""+Program+" help <command>\" prints its flags):\n  regress   Check every function of a list.\n")
		},
		Commands: map[string]func(io.Writer){
			"regress": cliargs.Command(Program+" regress [flags]", "Check every function of a list.",
				func() { runRegress(nil, io.Discard, io.Discard, nil) }),
		},
	}
}

// listFlag is a flag that may be given more than once.
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	*l = append(*l, v)
	return nil
}

// common holds the flags both modes share.
type common struct {
	target, functions, compiler, compilerDir, compilerProgram, runnerMode *string
	symbolsFile, functionsSHA, symbolsSHA                                 *string
	maxMasked                                                             *int
	strictPaths, fromNames, fromHeader                                    *bool
	includeDirs                                                           listFlag
}

func addCommon(fs *flag.FlagSet) *common {
	c := &common{
		target:          fs.String("target", "", "the program to match: an ELF32 MIPS executable or a z64 ROM"),
		functions:       fs.String("functions", ".reddington/functions.toml", "the function list"),
		compiler:        fs.String("compiler", "", "ee-gcc-2.9-991111 or ido-5.3"),
		compilerDir:     fs.String("compiler-dir", "", "the directory of the unpacked compiler"),
		compilerProgram: fs.String("compiler-program", "", "the compiler driver, when not at its usual place"),
		runnerMode:      fs.String("runner", "", "native or wine; the compiler's usual one when empty"),
		symbolsFile:     fs.String("symbols", "", "a symbol map: [[symbol]] name, address; _gp is the global pointer"),
		functionsSHA:    fs.String("functions-sha256", "", "pin of the function list"),
		symbolsSHA:      fs.String("symbols-sha256", "", "pin of the symbol map"),
		maxMasked:       fs.Int("max-masked", 0, "unresolved relocated bytes a SAME verdict may contain"),
		strictPaths:     fs.Bool("strict-paths", false, "refuse a function list or symbol map inside the current directory"),
		fromNames:       fs.Bool("symbols-from-names", false, "resolve names such as func_80001000_2000 to their address"),
		fromHeader:      fs.Bool("flags-from-header", false, "take the switches from the source header's flags="),
	}
	fs.Var(&c.includeDirs, "include-dir", "an include directory inside the tree; may be given more than once")
	return c
}

// load reads the flags, applies the path rule and the pins and reads the function list and the symbol map.
func (c *common) load(fs *flag.FlagSet, args []string) (gate.Config, []gate.Function, error) {
	var none gate.Config
	if err := fs.Parse(args); err != nil {
		return none, nil, err
	}
	if fs.NArg() != 0 {
		return none, nil, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	for _, req := range []struct{ name, value string }{{"--target", *c.target}, {"--compiler", *c.compiler}} {
		if req.value == "" {
			return none, nil, errors.New(req.name + " is required")
		}
	}
	if *c.compilerDir == "" && *c.compilerProgram == "" {
		return none, nil, errors.New("--compiler-dir is required")
	}
	if _, err := gate.CompilerByID(*c.compiler); err != nil {
		return none, nil, err
	}
	if *c.symbolsFile == "" && *c.symbolsSHA != "" {
		return none, nil, errors.New("--symbols-sha256 needs --symbols")
	}
	if *c.strictPaths {
		for _, f := range []string{*c.functions, *c.symbolsFile} {
			if f == "" {
				continue
			}
			if err := gate.RequireOutsideTree(f); err != nil {
				return none, nil, err
			}
		}
	}
	list, err := gate.LoadFunctions(*c.functions, *c.functionsSHA)
	if err != nil {
		return none, nil, err
	}
	cfg := gate.Config{
		Target: *c.target, Compiler: *c.compiler, CompilerDir: *c.compilerDir, CompilerProgram: *c.compilerProgram,
		Runner: *c.runnerMode, IncludeDirs: c.includeDirs, MaxMasked: *c.maxMasked,
		SymbolsFromNames: *c.fromNames, FlagsFromHeader: *c.fromHeader,
	}
	if *c.symbolsFile != "" {
		if cfg.Symbols, err = gate.LoadSymbols(*c.symbolsFile, *c.symbolsSHA); err != nil {
			return none, nil, err
		}
	}
	return cfg, list, nil
}

func newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return fs
}

func runSingle(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := newFlags("reddington-mipsgate")
	c := addCommon(fs)
	function := fs.String("function", "", "the function to check")
	flagsFile := fs.String("flags-file", ".reddington/flags", "a switch set that overrides the list's")
	cfg, list, err := c.load(fs, args)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	if *function == "" {
		return usageError(stderr, "--function is required")
	}
	if cfg.Function, err = gate.FindFunction(list, *function); err != nil {
		return usageError(stderr, err.Error())
	}
	if raw, err := os.ReadFile(*flagsFile); err == nil {
		text := strings.TrimSpace(string(raw))
		cfg.Flags = &text
	} else if !errors.Is(err, os.ErrNotExist) {
		return usageError(stderr, "read switch override: "+err.Error())
	}
	verdict, err := gate.Check(context.Background(), cfg, runner)
	result := gate.Result{Function: cfg.Function, Verdict: verdict, Err: err}
	switch classify(result) {
	case classSame:
		_, _ = fmt.Fprintln(stdout, "SAME "+verdict.Reason)
	case classDifferent:
		_, _ = fmt.Fprintln(stdout, "DIFFERENT "+rowDetail(result))
	case classError:
		return usageError(stderr, err.Error())
	default:
		_, _ = fmt.Fprintln(stdout, "COMPILE-FAILED "+oneLine(err.Error()))
	}
	return exitCodes[classify(result)]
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
