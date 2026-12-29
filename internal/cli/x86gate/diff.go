package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/settings"
)

// runDiff gates one source as every other command does, prints the gate's own line, and then the target's instructions
// beside the source's: registers as they are, addresses and call targets masked, jumps as offsets. It reads 32-bit
// targets only. The output is a disassembly of the target, to be read on the screen and never committed.
// Exit 0: SAME. Exit 1: DIFFERENT. Exit 2: the source was refused or does not compile. Exit 3: usage.
func runDiff(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fl := flag.NewFlagSet("reddington-x86gate diff", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	c := addCommon(fl)
	candidates := c.set.List(settings.X86Candidate)
	flagsFile := c.set.String(settings.X86FlagsFile)
	fail := func(err error) int { return usageError(stderr, "diff: "+err.Error()) }
	if err := parse(fl, args, c); err != nil {
		return fail(err)
	}
	paths, err := sourcesOf(*candidates)
	if err != nil || len(paths) != 1 {
		return fail(errors.New("--candidate must name exactly one source file"))
	}
	cfg, list, err := c.loadForSources(stderr, *flagsFile)
	if err != nil {
		return fail(err)
	}
	a := readAttempt(list, paths[0])
	if !a.ready() {
		return fail(errors.New(a.problem))
	}
	if a.fn.Segmented() {
		return fail(errors.New("it reads the instructions of a 32-bit program only, and this function is 16-bit"))
	}
	cfg.Function, cfg.Listing = a.fn, &gate.Listing{}
	v, err := gate.Check(context.Background(), cfg, runner)
	a.res = gate.Result{Function: a.fn, Verdict: v, Err: err}
	_, _ = fmt.Fprintln(stdout, a.says())
	switch classify(a.res) {
	case classSame:
		return 0
	case classCompileFailed, classRefused:
		return 2
	case classError:
		return 3
	}
	if len(cfg.Listing.Target) == 0 {
		return fail(errors.New("the target is not a 32-bit image, so there is no listing"))
	}
	_, _ = fmt.Fprintf(stdout, "== 0x%08x target %d instructions, source %d\n", a.fn.Address, len(cfg.Listing.Target),
		len(cfg.Listing.Candidate))
	for _, line := range cfg.Listing.Diff() {
		_, _ = fmt.Fprintln(stdout, line)
	}
	return 1
}
