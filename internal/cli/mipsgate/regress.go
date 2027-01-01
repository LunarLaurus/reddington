package mipsgate

import (
	"context"
	"errors"
	"fmt"
	"io"

	"reddington/internal/adapters/mips/gate"
)

// The classes of a result, in the order of the summary line.
const (
	classSame = iota
	classDifferent
	classRefused
	classCompileFailed
	classError
)

var (
	verdictWords = [...]string{"SAME", "DIFFERENT", "REFUSED", "COMPILE-FAILED", "ERROR"}
	exitCodes    = [...]int{0, 1, 2, 2, 3}
)

// classify says which class a result falls in.
func classify(r gate.Result) int {
	var compileErr *gate.CompileError
	var refused *gate.RefusedError
	switch {
	case errors.As(r.Err, &refused):
		return classRefused
	case errors.As(r.Err, &compileErr):
		return classCompileFailed
	case r.Err != nil:
		return classError
	case r.Verdict.Same:
		return classSame
	}
	return classDifferent
}

// rowDetail is the text after the verdict word.
func rowDetail(r gate.Result) string {
	if r.Err != nil {
		return oneLine(r.Err.Error())
	}
	line := oneLine(r.Verdict.Reason)
	if r.Verdict.Distance != nil {
		line += "; DISTANCE " + r.Verdict.Distance.String()
	}
	return line
}

// runRegress checks every function of the list. It exits 3 for any error, else 2 for any refusal or compile failure,
// else 1 for any difference.
func runRegress(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := newFlags("reddington-mipsgate regress")
	c := addCommon(fs)
	jobs := fs.Int("jobs", 1, fmt.Sprintf("compiles at once, up to %d", gate.MaxJobs))
	cfg, list, err := c.load(fs, args)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	if *jobs < 1 {
		return usageError(stderr, fmt.Sprintf("--jobs %d is below 1", *jobs))
	}
	results, err := gate.RunAll(context.Background(), cfg, list, *jobs, runner)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	var count [len(verdictWords)]int
	resolved, masked, exit := 0, 0, 0
	for _, r := range results {
		class := classify(r)
		count[class]++
		exit = max(exit, exitCodes[class])
		resolved += r.Verdict.Resolved
		masked += r.Verdict.Masked
		_, _ = fmt.Fprintf(stdout, "%s 0x%08x %d %s %s\n", r.Function.Name, r.Function.Address, r.Function.Size,
			verdictWords[class], rowDetail(r))
	}
	failed := ""
	if count[classError] > 0 {
		failed = fmt.Sprintf(" %d errors,", count[classError])
	}
	_, _ = fmt.Fprintf(stdout, "%d functions: %d SAME, %d DIFFERENT, %d refused, %d compile failed,%s %d resolved references, %d masked\n",
		len(results), count[classSame], count[classDifferent], count[classRefused], count[classCompileFailed], failed,
		resolved, masked)
	return exit
}
