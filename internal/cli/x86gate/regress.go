package x86gate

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
	"reddington/internal/settings"
)

// outcome classes of one function in a regress or stitch run.
const (
	classSame = iota
	classDifferent
	classRefused
	classCompileFailed
	classError
	classMoved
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
	case r.Verdict.Moved:
		return classMoved
	}
	return classDifferent
}

// verdictWord is the first word of a function's line.
var verdictWord = map[int]string{
	classSame: "SAME", classDifferent: "DIFFERENT", classRefused: "REFUSED", classCompileFailed: "COMPILE-FAILED", classError: "ERROR",
	classMoved: "SAME-MOVED",
}

// exitMoved is the exit code of a run whose worst result is a SAME-MOVED that was not expected: it proves less than SAME, so
// it never exits 0 unless the function is listed in --expect-moved.
const exitMoved = 4

// summary counts the results of a regress run. MovedUnexpected counts the SAME-MOVED functions that --expect-moved does not
// list.
type summary struct {
	Functions, Same, Moved, MovedUnexpected, Different, Refused, CompileFailed, Errors, Resolved, Masked int
}

// summarize counts results with no function expected to be SAME-MOVED.
func summarize(results []gate.Result) summary { return summarizeExpecting(results, nil) }

// summarizeExpecting counts results; expected holds the addresses whose SAME-MOVED verdict --expect-moved accepts.
func summarizeExpecting(results []gate.Result, expected map[uint32]bool) summary {
	s := summary{Functions: len(results)}
	for _, r := range results {
		switch classify(r) {
		case classSame:
			s.Same++
		case classMoved:
			s.Moved++
			if !expected[r.Function.Address] {
				s.MovedUnexpected++
			}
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

// exitCode is 3 for any error, else 2 for any refusal or compile failure, else 1 for any difference, else 4 for any
// SAME-MOVED that is not expected, else 0.
func (s summary) exitCode() int {
	switch {
	case s.Errors > 0:
		return 3
	case s.Refused+s.CompileFailed > 0:
		return 2
	case s.Different > 0:
		return 1
	case s.MovedUnexpected > 0:
		return exitMoved
	}
	return 0
}

func (s summary) line() string {
	errs, moved := "", ""
	switch {
	case s.Moved > 0 && s.MovedUnexpected < s.Moved:
		moved = fmt.Sprintf(" %d SAME-MOVED (%d expected),", s.Moved, s.Moved-s.MovedUnexpected)
	case s.Moved > 0:
		moved = fmt.Sprintf(" %d SAME-MOVED,", s.Moved)
	}
	if s.Errors > 0 {
		errs = fmt.Sprintf(" %d errors,", s.Errors)
	}
	return fmt.Sprintf("%d functions: %d SAME,%s %d DIFFERENT, %d refused, %d compile failed,%s %d resolved references, %d masked",
		s.Functions, s.Same, moved, s.Different, s.Refused, s.CompileFailed, errs, s.Resolved, s.Masked)
}

// detail is the text after the verdict word.
func detail(r gate.Result) string {
	if r.Err != nil {
		return oneLine(r.Err.Error())
	}
	return oneLine(r.Verdict.Reason)
}

// rowDistance is the gate's DISTANCE of a DIFFERENT function, the same counts single-function mode prints, or "" for
// any other verdict. It holds counts only, never the target's bytes.
func rowDistance(r gate.Result) string {
	if classify(r) != classDifferent || r.Verdict.Distance == nil {
		return ""
	}
	return r.Verdict.Distance.String()
}

// jsonLanes are the counts of a DIFFERENT function, one per lane of gate.LaneNames and in their order. There is no total:
// nothing may be ranked by one. bytes is the count inside aligned instructions, as pages show it; the ranked count is
// the bytes of Distance.
type jsonLanes struct {
	Order      int `json:"order"`
	Size       int `json:"size"`
	Slots      int `json:"slots"`
	RegsLocal  int `json:"regs_local"`
	RegsEval   int `json:"regs_eval"`
	Bytes      int `json:"bytes"`
	References int `json:"references"`
	Data       int `json:"data"`
	Body       int `json:"body"`
	Masked     int `json:"masked"`
	NoRet      int `json:"no_ret"`
	Bases      int `json:"bases"`
}

// rowLanes is the lanes of a DIFFERENT function that was measured, or nil.
func rowLanes(r gate.Result) *jsonLanes {
	if rowDistance(r) == "" {
		return nil
	}
	d := r.Verdict.Distance
	return &jsonLanes{Order: d.Order, Size: d.Size, Slots: d.Slots, RegsLocal: d.RegsLocal, RegsEval: d.RegsEval,
		Bytes: d.AlignedBytes, References: d.References, Data: d.Data, Body: d.Body, Masked: d.Masked, NoRet: d.NoRet,
		Bases: d.Bases}
}

// rowDetail is the text after the verdict word on a regress line: the detail, and for a DIFFERENT function its
// distance, in single-function mode's form, so that a whole list is scored in one run.
func rowDetail(r gate.Result) string {
	if d := rowDistance(r); d != "" {
		return detail(r) + "; DISTANCE " + d
	}
	return detail(r)
}

func runRegress(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate regress", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	jobs := c.set.Int(settings.X86Jobs)
	asJSON := c.set.Bool(settings.X86JSON)
	table := c.pathFlag(settings.X86CSV)
	inlineTable := c.pathFlag(settings.X86InlineCSV)
	failsTable := c.pathFlag(settings.X86FailsCSV)
	scoreTable := c.pathFlag(settings.X86Scores)
	expectMoved := c.pathFlag(settings.X86ExpectMoved)
	if err := parse(fs, args, c); err != nil {
		return usageError(stderr, err.Error())
	}
	if *expectMoved != "" && !*c.movedBlocks {
		return usageError(stderr, "--expect-moved needs --moved-blocks")
	}
	if *jobs < 1 {
		return usageError(stderr, fmt.Sprintf("--jobs %d is below 1", *jobs))
	}
	cfg, list, err := c.load(stderr)
	if err != nil {
		return usageError(stderr, err.Error())
	}
	var expected map[uint32]bool
	if *expectMoved != "" {
		if expected, err = loadExpectedMoved(*expectMoved, list); err != nil {
			return usageError(stderr, err.Error())
		}
	}
	cfg.Batch = gate.DefaultBatch
	heldBefore := gate.HeldOutputs()
	sessionsBefore, batchedBefore := gate.Batches()
	results := gate.RunAll(context.Background(), cfg, list, *jobs, runner)
	if sessions, batched := gate.Batches(); sessions > sessionsBefore {
		_, _ = fmt.Fprintf(stderr, "NOTE %d of %d functions were compiled in %d batches\n", batched-batchedBefore, len(list),
			sessions-sessionsBefore)
	}
	if held := gate.HeldOutputs() - heldBefore; held > 0 {
		_, _ = fmt.Fprintf(stderr, "NOTE %d compiles exited with success while a process they started still held the output; "+
			"each was counted as run and its object checked\n", held)
	}
	sum := summarizeExpecting(results, expected)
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
	if *failsTable != "" {
		if err := writeFailsTable(*failsTable, results); err != nil {
			return usageError(stderr, err.Error())
		}
	}
	if *scoreTable != "" {
		if err := writeScores(*scoreTable, cfg.Target, results); err != nil {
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
		_, _ = fmt.Fprintf(stdout, "%s 0x%08x %d %s %s\n", r.Function.Name, r.Function.Address, r.Function.Size,
			verdictWord[classify(r)], rowDetail(r))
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
	// Distance is the DISTANCE of a DIFFERENT function ("order=N size=N ..."), empty for any other verdict.
	Distance string `json:"distance,omitempty"`
	// Lanes are the counts of a DIFFERENT function, absent for any other verdict.
	Lanes *jsonLanes `json:"lanes,omitempty"`
}

// jsonSummary is the totals in the JSON report.
type jsonSummary struct {
	Functions int `json:"functions"`
	Same      int `json:"same"`
	Moved     int `json:"same_moved,omitempty"`
	// MovedUnexpected is how many SAME-MOVED functions --expect-moved does not list; any makes the exit code 4.
	MovedUnexpected int `json:"same_moved_unexpected,omitempty"`
	Different       int `json:"different"`
	Refused         int `json:"refused"`
	CompileFailed   int `json:"compile_failed"`
	Errors          int `json:"errors"`
	Resolved        int `json:"resolved"`
	Masked          int `json:"masked"`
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

// writeFailsTable writes the table of the listed functions that do not pass: every verdict but SAME and SAME-MOVED. The
// progress figures take a MATCH line named here (by address and file name) out of the functions that pass. The two class
// columns are kept for tables written before and stay empty. It has no comment line, so it changes only with the result.
func writeFailsTable(path string, results []gate.Result) error {
	var rows []string
	for _, r := range results {
		if class := classify(r); class != classSame && class != classMoved {
			rows = append(rows, fmt.Sprintf("0x%08x,%s,%s,,\n", r.Function.Address, r.Function.Source, verdictWord[class]))
		}
	}
	sort.Strings(rows)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return fmt.Errorf("regress: --fails-csv: %w", err)
	}
	text := "address,file,why,class_in_exe,class_in_file\n" + strings.Join(rows, "")
	if err := os.WriteFile(path, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a file of the repository
		return fmt.Errorf("regress: --fails-csv: %w", err)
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
			FirstDiff: r.Verdict.FirstDiff, Detail: detail(r), Distance: rowDistance(r), Lanes: rowLanes(r),
		})
	}
	raw, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(w, "%s\n", raw)
	return err
}
