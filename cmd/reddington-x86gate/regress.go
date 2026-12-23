package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"reddington/internal/adapters/x86/gate"
)

// defaultJobs is how many functions regress checks at once unless --jobs says otherwise.
const defaultJobs = 2

// outcome classes of one function in a regress or stitch run.
const (
	classSame = iota
	classDifferent
	classRefused
	classCompileFailed
	classError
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

// verdictWord is the first word of a function's line.
var verdictWord = map[int]string{
	classSame: "SAME", classDifferent: "DIFFERENT", classRefused: "REFUSED", classCompileFailed: "COMPILE-FAILED", classError: "ERROR",
}

// summary counts the results of a regress run.
type summary struct {
	Functions, Same, Different, Refused, CompileFailed, Errors, Resolved, Masked int
}

func summarize(results []gate.Result) summary {
	s := summary{Functions: len(results)}
	for _, r := range results {
		switch classify(r) {
		case classSame:
			s.Same++
		case classDifferent:
			s.Different++
		case classRefused:
			s.Refused++
		case classCompileFailed:
			s.CompileFailed++
		case classError:
			s.Errors++
		}
		s.Resolved += r.Verdict.Resolved
		s.Masked += r.Verdict.Masked
	}
	return s
}

// exitCode is 3 for any error, else 2 for any refusal or compile failure, else 1 for any difference, else 0.
func (s summary) exitCode() int {
	switch {
	case s.Errors > 0:
		return 3
	case s.Refused+s.CompileFailed > 0:
		return 2
	case s.Different > 0:
		return 1
	}
	return 0
}

func (s summary) line() string {
	errs := ""
	if s.Errors > 0 {
		errs = fmt.Sprintf(" %d errors,", s.Errors)
	}
	return fmt.Sprintf("%d functions: %d SAME, %d DIFFERENT, %d refused, %d compile failed,%s %d resolved references, %d masked",
		s.Functions, s.Same, s.Different, s.Refused, s.CompileFailed, errs, s.Resolved, s.Masked)
}

// detail is the text after the verdict word.
func detail(r gate.Result) string {
	if r.Err != nil {
		return oneLine(r.Err.Error())
	}
	return oneLine(r.Verdict.Reason)
}

func runRegress(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate regress", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	jobs := fs.Int("jobs", defaultJobs, "functions checked at once (1 to 4; more is cut to 4)")
	asJSON := fs.Bool("json", false, "write a machine-readable report instead of one line per function")
	table := fs.String("csv", "", "also write the gate table, for a repository's progress page: address, size, verdict, "+
		"resolved and masked of each function, no detail")
	inlineTable := fs.String("inline-csv", "", "also write the inline functions the compiler wrote that SAME functions "+
		"proved equal to the target: address, size, masked, the compiler's name and the function that proved it")
	if err := parse(fs, args, c); err != nil {
		return usageError(stderr, err.Error())
	}
	if *jobs < 1 {
		return usageError(stderr, fmt.Sprintf("--jobs %d is below 1", *jobs))
	}
	cfg, list, err := c.load(stderr)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	results := gate.RunAll(context.Background(), cfg, list, *jobs, runner)
	sum := summarize(results)
	if *table != "" {
		if err := writeTable(*table, results, sum); err != nil {
			return usageError(stderr, err.Error())
		}
	}
	if *inlineTable != "" {
		if err := writeInlineTable(*inlineTable, results, sum); err != nil {
			return usageError(stderr, err.Error())
		}
	}
	if *asJSON {
		if err := writeJSON(stdout, results, sum); err != nil {
			return usageError(stderr, err.Error())
		}
		return sum.exitCode()
	}
	for _, r := range results {
		_, _ = fmt.Fprintf(stdout, "%s 0x%08x %d %s %s\n", r.Function.Name, r.Function.Address, r.Function.Size, verdictWord[classify(r)], detail(r))
	}
	_, _ = fmt.Fprintln(stdout, sum.line())
	return sum.exitCode()
}

// jsonFunction is one function in the JSON report.
type jsonFunction struct {
	Name      string `json:"name"`
	Address   string `json:"address"`
	Size      int    `json:"size"`
	Verdict   string `json:"verdict"`
	Resolved  int    `json:"resolved"`
	Masked    int    `json:"masked"`
	FirstDiff *int   `json:"first_diff"`
	Detail    string `json:"detail"`
}

// jsonSummary is the totals in the JSON report.
type jsonSummary struct {
	Functions     int `json:"functions"`
	Same          int `json:"same"`
	Different     int `json:"different"`
	Refused       int `json:"refused"`
	CompileFailed int `json:"compile_failed"`
	Errors        int `json:"errors"`
	Resolved      int `json:"resolved"`
	Masked        int `json:"masked"`
}

// jsonReport is the whole JSON document. The field order is the order of the output and does not change.
type jsonReport struct {
	Functions []jsonFunction `json:"functions"`
	Summary   jsonSummary    `json:"summary"`
	ExitCode  int            `json:"exit_code"`
}

// writeTable writes the gate table: one row per function with its address, size, verdict and reference counts, under a
// comment that says when and with what result the run was made. It holds no detail text, so no byte of the target can
// reach a repository through it.
func writeTable(path string, results []gate.Result, sum summary) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# reddington-x86gate regress, %s, %s\n", time.Now().UTC().Format("2006-01-02 15:04 UTC"), sum.line())
	b.WriteString("address,size,verdict,resolved,masked\n")
	for _, r := range results {
		fmt.Fprintf(&b, "0x%08x,%d,%s,%d,%d\n", r.Function.Address, r.Function.Size, verdictWord[classify(r)],
			r.Verdict.Resolved, r.Verdict.Masked)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("regress: --csv: %w", err)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil { //nolint:gosec // G306: a file of the repository
		return fmt.Errorf("regress: --csv: %w", err)
	}
	return nil
}

// inlineRow is one inline function in the inline table, with the function whose SAME verdict proved it.
type inlineRow struct {
	proof gate.InlineProof
	via   string
}

// writeInlineTable writes the inline table: one row per inline function a SAME verdict found equal to the target, by
// address. When several functions prove the same one, the row with the fewest masked bytes is kept, then the first
// function by name, so the file does not change from run to run. Like the gate table it holds no detail text and no
// byte of the target.
func writeInlineTable(path string, results []gate.Result, sum summary) error {
	best := map[uint32]inlineRow{}
	for _, r := range results {
		if classify(r) != classSame {
			continue
		}
		for _, p := range r.Verdict.Inline {
			old, seen := best[p.Address]
			if !seen || p.Masked < old.proof.Masked || (p.Masked == old.proof.Masked && r.Function.Name < old.via) {
				best[p.Address] = inlineRow{p, r.Function.Name}
			}
		}
	}
	rows := make([]inlineRow, 0, len(best))
	for _, row := range best {
		rows = append(rows, row)
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].proof.Address < rows[j].proof.Address })
	var b strings.Builder
	fmt.Fprintf(&b, "# reddington-x86gate regress, %s, %s; %d inline functions proved\n",
		time.Now().UTC().Format("2006-01-02 15:04 UTC"), sum.line(), len(rows))
	b.WriteString("address,size,masked,name,via\n")
	for _, row := range rows {
		fmt.Fprintf(&b, "0x%08x,%d,%d,%s,%s\n", row.proof.Address, row.proof.Size, row.proof.Masked, row.proof.Name, row.via)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("regress: --inline-csv: %w", err)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil { //nolint:gosec // G306: a file of the repository
		return fmt.Errorf("regress: --inline-csv: %w", err)
	}
	return nil
}

// writeJSON writes the report. It holds names, addresses, sizes, verdicts, counts and positions, never target bytes.
func writeJSON(w io.Writer, results []gate.Result, sum summary) error {
	rep := jsonReport{
		Functions: make([]jsonFunction, 0, len(results)),
		Summary:   jsonSummary(sum),
		ExitCode:  sum.exitCode(),
	}
	for _, r := range results {
		rep.Functions = append(rep.Functions, jsonFunction{
			Name: r.Function.Name, Address: fmt.Sprintf("0x%08x", r.Function.Address), Size: r.Function.Size,
			Verdict: verdictWord[classify(r)], Resolved: r.Verdict.Resolved, Masked: r.Verdict.Masked,
			FirstDiff: r.Verdict.FirstDiff, Detail: detail(r),
		})
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}
