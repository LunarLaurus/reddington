package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/settings"
)

// runScore gates every source named by --candidate whose header says OPEN and lists them nearest first, the ones that now
// say SAME on top. It writes nothing. After a change to the gate, to the compiler or to a shared header it shows which
// of a project's open functions now match and which are closest. A source that cannot be gated is a row of its own, and
// never ends the run.
func runScore(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fl := flag.NewFlagSet("reddington-x86gate score", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	c := addCommon(fl)
	candidates := c.set.List(settings.X86Candidate)
	jobs := c.set.Int(settings.X86Jobs)
	flagsFile := c.set.String(settings.X86FlagsFile)
	fail := func(err error) int { return usageError(stderr, "score: "+err.Error()) }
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
	var open []*attempt
	for _, path := range paths {
		a := readAttempt(list, path)
		if a.state == "OPEN" {
			open = append(open, a)
		}
	}
	gateAttempts(context.Background(), cfg, open, *jobs, runner)

	const (
		rankSame = iota
		rankMeasured
		rankOther
	)
	rank := func(a *attempt) int {
		switch {
		case a.matches():
			return rankSame
		case a.distance() != nil:
			return rankMeasured
		}
		return rankOther
	}
	sort.SliceStable(open, func(i, j int) bool {
		a, b := open[i], open[j]
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		return rank(a) == rankMeasured && a.distance().Nearer(*b.distance())
	})
	var count [3]int
	for _, a := range open {
		count[rank(a)]++
		_, _ = fmt.Fprintf(stdout, "%s %s\n", a.path, a.says())
	}
	_, _ = fmt.Fprintf(stdout, "%d open: %d now SAME, %d measured, %d not measured\n",
		len(open), count[rankSame], count[rankMeasured], count[rankOther])
	return 0
}
