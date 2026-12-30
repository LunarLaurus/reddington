package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strconv"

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
	// Each answer is told on stderr as it comes, so that a run which is stopped has said what it found; the ordered
	// report follows on stdout.
	for from, chunk := 0, max(*jobs, 1); from < len(open); from += chunk {
		part := open[from:min(from+chunk, len(open))]
		gateAttempts(context.Background(), cfg, part, *jobs, runner)
		for i, a := range part {
			_, _ = fmt.Fprintf(stderr, "score: %d of %d: %s %s\n", from+i+1, len(open), a.path, a.says())
		}
	}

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
		hint := ""
		if rank(a) == rankMeasured {
			hint = retargetHint(a.res.Verdict.Reason)
		}
		_, _ = fmt.Fprintf(stdout, "%s %s%s\n", a.path, a.says(), hint)
	}
	_, _ = fmt.Fprintf(stdout, "%d open: %d now SAME, %d measured, %d not measured\n",
		len(open), count[rankSame], count[rankMeasured], count[rankOther])
	return 0
}

// wrongData reads the gate's fault for a data reference whose name carries the address it was guessed to sit at.
var wrongData = regexp.MustCompile(`to "_?(g_|DAT_)([0-9a-fA-F]{8})": expected address 0x([0-9a-f]{8}), ` +
	`the target \w+ address 0x([0-9a-f]{8})`)

// retargetHint gives the name that would make such a reference right, or "". A table indexed from the wrong base, as in
// table[i - 7] for a table that starts seven elements later, compiles to the same instructions and misses only here.
func retargetHint(reason string) string {
	m := wrongData.FindStringSubmatch(reason)
	if m == nil {
		return ""
	}
	var n [3]uint64
	for i := range n {
		v, err := strconv.ParseUint(m[2+i], 16, 32)
		if err != nil {
			return ""
		}
		n[i] = v
	}
	return fmt.Sprintf("; try %s%08x", m[1], (n[0]+n[2]-n[1])&0xffffffff)
}
