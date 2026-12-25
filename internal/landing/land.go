package landing

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/attribution"
	"reddington/internal/prbot"
)

// The ways a run stops without landing what it was given. Each leaves the project's main branch as it was.
var (
	// ErrBaseRed: the project's check is red on the base itself, so a red result says nothing about the functions. Nothing is
	// refused.
	ErrBaseRed = errors.New("landing: the project's check is red on the base branch itself; nothing was refused")
	// ErrBaseRedOnForge: the forge's check is not green on the base, so a red pull request proves nothing about its functions.
	ErrBaseRedOnForge = errors.New("landing: the forge's check is not green on the base branch; nothing was refused")
	// ErrBranchExists: the remote already holds the branch this batch would use, so an earlier run is not finished.
	ErrBranchExists = errors.New("landing: the branch of this batch exists on the remote already; the earlier run is not finished")
	// ErrCheckTimeout: the forge's check did not report in time. The pull request stays open.
	ErrCheckTimeout = errors.New("landing: the forge's check did not report in time")
	// ErrJointFailure: every part of the batch passes alone and together they do not.
	ErrJointFailure = errors.New("landing: the functions pass the check apart but not together")
	// ErrNothingGreen: no function passed the forge's check, which points at the check and not at the functions.
	ErrNothingGreen = errors.New("landing: no function passed the forge's check; nothing was refused")
)

// Project holds what is the project's own: where its files are and which of its tools to run. Every value comes from the
// operator's settings.
type Project struct {
	// ID is the project's public id.
	ID string
	// Repo is "owner/repo" on the forge.
	Repo string
	// SrcDir, FunctionsFile, OpenFile and StatusFile are paths in the repository.
	SrcDir, FunctionsFile, OpenFile, StatusFile string
	// SymbolsFile is the project's symbol map in the repository; empty means DefaultSymbolsFile.
	SymbolsFile string
	// Write are the tools that regenerate the project's generated files from the sources, run in order.
	Write []Command
	// Status is the progress check that is run until STATUS.md agrees with the headers. It prints what to write.
	Status Command
	// Checks are the project's own required check, run locally before anything is pushed.
	Checks []Command
	// CheckName is the name of the required check on the forge.
	CheckName string
}

// Options are the values of one run.
type Options struct {
	Project Project
	// Credit is the public identity fleet work is credited to.
	Credit attribution.Identity
	// BranchPrefix starts the name of the branch, for example "reddington/landing".
	BranchPrefix string
	// Limit is the most functions in the pull request.
	Limit int
	// Real says whether to push, open the pull request, merge and record refusals. Without it the run stops after the local
	// check and changes nothing outside the working copy.
	Real bool
	// Labels are put on the pull request when it is opened, for example "minor" and "type/feature". They are the project's
	// own, declared in its config. A real run needs at least one and stops before it pushes when the repository does not
	// define one of them; a dry run needs none.
	Labels []string
	// Poll is the wait between two looks at the forge's check, and Timeout bounds the sum of those waits.
	Poll, Timeout time.Duration
	// TailFill are the family's fill bytes, for proving that a tail is padding.
	TailFill []byte
	// RetryRefused takes units again that the ledger holds as refused. By default a real run skips them, so a rerun of a batch
	// does not repeat the bisect of a unit that already failed. A dry run never asks the ledger.
	RetryRefused bool
}

// Deps are the parts of a run that touch the outside. A dry run needs only Repo and Tools.
type Deps struct {
	Repo    *Repo
	Tools   ToolRunner
	Creator prbot.PRCreator
	Forge   Forge
	Ledger  RefusalSink
	// Tails reads the target's bytes to prove a tail; nil means no tail is ever called padding.
	Tails TailReader
	// Log receives the operator's own notes: which tool was red and what it printed. It may hold paths, so it is never public.
	Log func(string)
	// Sleep waits between polls; nil sleeps for real.
	Sleep func(ctx context.Context, d time.Duration) error
}

// Forge is what a landing asks of the forge after the pull request exists. *prbot.Host is one.
type Forge interface {
	CheckState(ctx context.Context, repo, sha, check string) (prbot.CheckState, error)
	Merge(ctx context.Context, repo string, number int, sha, title string) error
	Comment(ctx context.Context, repo string, number int, body string) error
	// CheckLabels fails, and changes nothing, unless the repository defines every label.
	CheckLabels(ctx context.Context, repo string, names []string) error
	// AddLabels puts the labels on the pull request.
	AddLabels(ctx context.Context, repo string, number int, names []string) error
}

// ReportFunction is one function of a report.
type ReportFunction struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	Size    int    `json:"size"`
	Tail    string `json:"tail"`
}

// Refusal is a function left out of the landing, and the public reason.
type Refusal struct {
	Name   string `json:"name"`
	Reason string `json:"reason"`
}

// Report is the public result of a run. It holds no path, host or token.
type Report struct {
	Project    string `json:"project"`
	ReleaseTag string `json:"release_tag"`
	Real       bool   `json:"real"`
	BaseSHA    string `json:"base_sha,omitempty"`
	Branch     string `json:"branch,omitempty"`
	HeadSHA    string `json:"head_sha,omitempty"`
	PRNumber   int    `json:"pr_number,omitempty"`
	PRURL      string `json:"pr_url,omitempty"`
	Merged     bool   `json:"merged"`
	// MergeCommit is the merge commit of the pull request on the base branch, found after the merge when the ledger takes the
	// base commit (BaseSink). BaseError is why the coordinator's base commit was not moved to it.
	MergeCommit string           `json:"merge_commit,omitempty"`
	BaseError   string           `json:"base_error,omitempty"`
	Landed      []ReportFunction `json:"landed"`
	Refused     []Refusal        `json:"refused"`
	Deferred    int              `json:"deferred_functions"`
	Skipped     []Skip           `json:"skipped"`
	LedgerError string           `json:"ledger_error,omitempty"`
}

var (
	repoPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	prefixPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9/_.-]{0,60}$`)
)

func cleanRelative(p string) bool {
	return p != "" && !path.IsAbs(p) && !strings.Contains(p, "\\") && path.Clean(p) == p && p != "." && !strings.HasPrefix(p, "../") && p != ".."
}

func (o Options) validate(d Deps) error {
	p := o.Project
	switch {
	case strings.TrimSpace(p.ID) == "":
		return errors.New("landing: the project id is required")
	case !repoPattern.MatchString(p.Repo):
		return errors.New("landing: the project's repository must be owner/repo")
	case !cleanRelative(p.SrcDir) || !cleanRelative(p.FunctionsFile) || !cleanRelative(p.OpenFile) || !cleanRelative(p.StatusFile):
		return errors.New("landing: the source directory and the generated files must be clean relative paths in the repository")
	case p.SymbolsFile != "" && !cleanRelative(p.SymbolsFile):
		return errors.New("landing: the symbol map must be a clean relative path in the repository")
	case len(p.Write) == 0 || len(p.Status) == 0 || len(p.Checks) == 0:
		return errors.New("landing: the project's write, status and check commands are required")
	case strings.TrimSpace(p.CheckName) == "":
		return errors.New("landing: the forge's required check name is required")
	case o.Limit < 1:
		return errors.New("landing: the cap must be at least one function")
	case !prefixPattern.MatchString(o.BranchPrefix) || !validBranch(o.BranchPrefix):
		return errors.New("landing: the branch prefix is not valid")
	case o.Poll <= 0 || o.Timeout <= 0:
		return errors.New("landing: the poll interval and the timeout must be positive")
	case d.Repo == nil || d.Tools == nil:
		return errors.New("landing: a repository and a tool runner are required")
	}
	for _, label := range o.Labels {
		if strings.TrimSpace(label) == "" || strings.ContainsFunc(label, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return errors.New("landing: a label must be a name without control characters")
		}
	}
	if _, err := attribution.LandingSubject(attribution.LandingOptions{ProjectID: p.ID, ReleaseTag: "v0.0.0", Credit: o.Credit,
		Functions: []attribution.LandedFunction{{Name: "x", Tail: "none"}}}); err != nil {
		return fmt.Errorf("landing: the credit: %w", err)
	}
	if o.Real && len(o.Labels) == 0 {
		return errors.New("landing: a real run needs the labels of the pull request, from the project's config")
	}
	if o.Real && (d.Creator == nil || d.Forge == nil || d.Ledger == nil) {
		return errors.New("landing: a real run needs a pull request creator, the forge and the ledger")
	}
	return nil
}

type lander struct {
	o      Options
	d      Deps
	batch  Batch
	report Report
	base   string
	gaps   map[uint32]int
}

// Land puts the batch on the project's main branch, or as much of it as the project's own checks allow. It stops after the
// local check unless Options.Real is set. The report is returned even with an error, so a stopped run can say how far it got.
func Land(ctx context.Context, o Options, d Deps, b Batch) (Report, error) {
	l := &lander{o: o, d: d, batch: b, report: Report{Project: o.Project.ID, ReleaseTag: b.ReleaseTag, Real: o.Real,
		Landed: []ReportFunction{}, Refused: []Refusal{}, Skipped: []Skip{}}}
	if err := o.validate(d); err != nil {
		return l.report, err
	}
	if d.Sleep == nil {
		l.d.Sleep = sleepFor
	}
	err := l.run(ctx)
	return l.report, err
}

func sleepFor(ctx context.Context, dur time.Duration) error {
	t := time.NewTimer(dur)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (l *lander) run(ctx context.Context) error {
	base, err := l.d.Repo.Sync(ctx)
	if err != nil {
		return err
	}
	l.base, l.report.BaseSHA = base, base
	if err := l.checkSymbols(); err != nil {
		return err
	}
	known, err := l.readBase()
	if err != nil {
		return err
	}
	l.gaps = known.gaps
	if l.o.Real && !l.o.RetryRefused {
		// A ledger that cannot be read stops the run: planning without it would repeat the refusals it exists to prevent.
		if known.base.Refused, err = l.d.Ledger.Refused(ctx); err != nil {
			return err
		}
	}
	plan := MakePlan(l.batch, known.base, l.o.Limit)
	l.report.Skipped = append(l.report.Skipped, plan.Skipped...)
	for _, u := range plan.Deferred {
		l.report.Deferred += u.Count()
	}
	if len(plan.Take) == 0 {
		return nil
	}
	l.report.Branch = l.branchName(plan.Take)
	if l.o.Real {
		// Fail closed before anything is pushed: a pull request without its labels is the fault this check prevents.
		if err := l.d.Forge.CheckLabels(ctx, l.o.Project.Repo, l.o.Labels); err != nil {
			return err
		}
		exists, err := l.d.Repo.RemoteHas(ctx, l.report.Branch)
		if err != nil {
			return err
		}
		if exists {
			return ErrBranchExists
		}
	}
	// A check that is red on the base alone says nothing about the functions.
	if err := l.d.Repo.Reset(ctx, base); err != nil {
		return err
	}
	if err := l.runChecks(ctx); err != nil {
		var red *RedError
		if errors.As(err, &red) {
			l.noteRed(red)
			return fmt.Errorf("%w (%s)", ErrBaseRed, red.Command)
		}
		return err
	}

	good, bad, err := l.bisect(ctx, plan.Take, l.localGreen)
	if err != nil {
		return err
	}
	refusals := l.refusals(bad)
	if len(good) == 0 {
		l.report.Refused = refusals
		return l.record(ctx, refusals)
	}
	if err := l.d.Repo.StartBranch(ctx, l.report.Branch, base); err != nil {
		return err
	}
	if _, err := l.materialize(ctx, good); err != nil {
		return err
	}
	if err := l.runChecks(ctx); err != nil {
		var red *RedError
		if errors.As(err, &red) {
			return fmt.Errorf("%w: %s", ErrJointFailure, red.Command)
		}
		return err
	}
	l.report.Landed = l.landed(good, l.gaps)
	l.report.Refused = refusals
	if !l.o.Real {
		return nil
	}
	return l.publish(ctx, good, refusals)
}

// baseState is what the project's base branch says about functions.
type baseState struct {
	base Base
	gaps map[uint32]int
}

type listFile struct {
	Function []struct {
		Address string `toml:"address"`
		Gap     int    `toml:"gap"`
	} `toml:"function"`
}

func readList(file string) (map[uint32]int, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // G304: a file of the working copy this tool owns
	if errors.Is(err, os.ErrNotExist) {
		return map[uint32]int{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("landing: %w", err)
	}
	var parsed listFile
	if err := toml.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("landing: %s: %w", filepath.Base(file), err)
	}
	out := map[uint32]int{}
	for _, f := range parsed.Function {
		text, ok := strings.CutPrefix(f.Address, "0x")
		v, perr := strconv.ParseUint(text, 16, 32)
		if !ok || perr != nil {
			return nil, fmt.Errorf("landing: %s: the address %q is not 0x and hex digits", filepath.Base(file), f.Address)
		}
		out[uint32(v)] = f.Gap
	}
	return out, nil
}

func (l *lander) readBase() (baseState, error) {
	dir := l.d.Repo.Dir
	st := baseState{base: Base{Files: map[string]bool{}, Addresses: map[uint32]bool{}}}
	entries, err := os.ReadDir(filepath.Join(dir, filepath.FromSlash(l.o.Project.SrcDir)))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return st, fmt.Errorf("landing: %w", err)
	}
	for _, e := range entries {
		st.base.Files[e.Name()] = true
	}
	matched, err := readList(filepath.Join(dir, filepath.FromSlash(l.o.Project.FunctionsFile)))
	if err != nil {
		return st, err
	}
	for a := range matched {
		st.base.Addresses[a] = true
	}
	st.gaps, err = readList(filepath.Join(dir, filepath.FromSlash(l.o.Project.OpenFile)))
	return st, err
}

func (l *lander) branchName(units []Unit) string {
	h := sha256.New()
	for _, u := range units {
		_, _ = h.Write([]byte(u.File + "\x00"))
		_, _ = h.Write(u.Source)
		_, _ = h.Write([]byte("\x00"))
	}
	return l.o.BranchPrefix + "/" + l.batch.ReleaseTag + "-" + hex.EncodeToString(h.Sum(nil))[:8]
}

func (l *lander) landed(units []Unit, gaps map[uint32]int) []ReportFunction {
	var out []ReportFunction
	for _, u := range units {
		for _, f := range u.Functions {
			tail := ClassifyTail(f.Address, f.Size, gaps[f.Address], l.d.Tails, l.o.TailFill)
			out = append(out, ReportFunction{Name: f.Name, Address: fmt.Sprintf("0x%08x", f.Address), Size: f.Size, Tail: tail.String()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Address < out[j].Address })
	return out
}

func (l *lander) refusals(bad []badUnit) []Refusal {
	out := []Refusal{}
	for _, b := range bad {
		for _, f := range b.unit.Functions {
			out = append(out, Refusal{Name: f.Name, Reason: b.reason})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// record writes the refusals to the ledger of a real run. A ledger that cannot be reached is reported, not fatal: the
// functions are left out either way.
func (l *lander) record(ctx context.Context, refusals []Refusal) error {
	if !l.o.Real {
		return nil
	}
	var failed []string
	for _, r := range refusals {
		if err := l.d.Ledger.Refuse(ctx, r.Name, r.Reason); err != nil {
			failed = append(failed, r.Name)
			l.report.LedgerError = err.Error()
		}
	}
	if len(failed) > 0 {
		return fmt.Errorf("landing: the ledger did not take the refusal of %s", strings.Join(failed, ", "))
	}
	return nil
}

// materialize writes the units, runs the project's write tools, reconciles STATUS.md and commits.
func (l *lander) materialize(ctx context.Context, set []Unit) (string, error) {
	dir := l.d.Repo.Dir
	for _, u := range set {
		target := filepath.Join(dir, filepath.FromSlash(l.o.Project.SrcDir), u.File)
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return "", fmt.Errorf("landing: %w", err)
		}
		if err := os.WriteFile(target, u.Source, 0o644); err != nil { //nolint:gosec // G306: a tracked source file
			return "", fmt.Errorf("landing: %w", err)
		}
	}
	for _, cmd := range l.o.Project.Write {
		out, code, err := l.d.Tools.Run(ctx, dir, cmd)
		if err != nil {
			return "", err
		}
		if code != 0 {
			return "", &RedError{Command: cmd.Label(), Output: out}
		}
	}
	if err := ReconcileStatus(ctx, l.d.Tools, dir, l.o.Project.StatusFile, l.o.Project.Status); err != nil {
		return "", err
	}
	msg, err := attribution.LandingCommitMessage(l.text(set))
	if err != nil {
		return "", err
	}
	sha, err := l.d.Repo.CommitAll(ctx, msg)
	if err != nil && strings.Contains(err.Error(), "nothing changed") {
		return l.d.Repo.Head(ctx)
	}
	return sha, err
}

func (l *lander) runChecks(ctx context.Context) error {
	for _, cmd := range l.o.Project.Checks {
		out, code, err := l.d.Tools.Run(ctx, l.d.Repo.Dir, cmd)
		if err != nil {
			return err
		}
		if code != 0 {
			return &RedError{Command: cmd.Label(), Output: out}
		}
	}
	return nil
}

func (l *lander) text(set []Unit) attribution.LandingOptions {
	var funcs []attribution.LandedFunction
	for _, r := range l.landed(set, l.gaps) {
		addr, _ := strconv.ParseUint(strings.TrimPrefix(r.Address, "0x"), 16, 32)
		funcs = append(funcs, attribution.LandedFunction{Name: r.Name, Address: uint32(addr), Size: r.Size, Tail: r.Tail})
	}
	return attribution.LandingOptions{ProjectID: l.o.Project.ID, ReleaseTag: l.batch.ReleaseTag, Credit: l.o.Credit, Functions: funcs}
}
