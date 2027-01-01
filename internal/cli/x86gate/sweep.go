package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/foreign"
	"reddington/internal/settings"
	"reddington/internal/tools/headers"
)

// leastFloor is the lowest first attempt floor there is, and the floor of every sweep.
const leastFloor = 10

// sweepOwn are the flags of sweep that search does not get. The value says whether the flag takes an argument.
var sweepOwn = map[string]bool{"drafts": true, "out": true, "passes": true, "any-meaning": false, "jobs": true,
	"flags-file": true, "functions": true, "functions-sha256": true, "seed": true, "learned-header": true}

// sweep is one run over a project's open functions.
type sweeper struct {
	in     keepInput
	out    string
	forSet []string // the arguments search is given
	seed   int
	any    bool
	stdout io.Writer
	stderr io.Writer
	// only, when not nil, holds the functions the drafts describe: no other is swept.
	only map[uint32]bool
	// shared holds the files left alone because they have more than one function.
	shared map[string]bool
	// outcome is the best that was written for each function.
	outcome map[uint32]int
}

// What sweep wrote for a function, the best last.
const (
	wroteFirst = iota + 1
	wroteNearer
	wroteMatch
)

var outcomeWord = [...]string{"nothing new kept", "first attempt kept", "nearer source kept", "matches"}

// runSweep takes each open function through the gate, a search and keep. With --drafts it starts from a folder of drafts,
// else from the sources the function list keeps. Nothing is written into the project except by keep, at its own floor;
// with --symbols-from-names an address name is a symbol, as for search and keep. The gate decides every MATCH. It never
// runs git. It searches with --keep-meaning first; what that leaves unmatched it searches with every rewrite and keeps
// only what matches.
func runSweep(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fl := flag.NewFlagSet("reddington-x86gate sweep", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	c := addCommon(fl)
	drafts := c.set.List(settings.X86SweepDrafts)
	out := c.pathFlag(settings.X86Out)
	passes := c.set.Int(settings.X86Passes)
	anyMeaning := c.set.Bool(settings.X86AnyMeaning)
	jobs := c.set.Int(settings.X86Jobs)
	flagsFile := c.set.String(settings.X86FlagsFile)
	// These say how to search; search reads them again from the arguments it is given.
	seed := c.set.Int(settings.X86Seed)
	c.pathFlag(settings.X86Table)
	c.set.Int(settings.X86Tries)
	c.set.List(settings.X86Also)
	c.set.Int(settings.X86Furthest)
	c.set.Int(settings.X86Depth)
	c.set.Int(settings.X86Shake)
	c.set.Int(settings.X86Close)
	learnFrom := c.set.List(settings.X86Learn)
	header := c.set.String(settings.X86LearnedHeader)
	fail := func(err error) int { return usageError(stderr, "sweep: "+err.Error()) }
	if err := parse(fl, args, c, namedFlag{"--out", out}); err != nil {
		return fail(err)
	}
	switch {
	case *passes < 1:
		return fail(errors.New("--passes must be 1 or more"))
	case *c.maxMasked != 0:
		return fail(errors.New("only --max-masked 0 is swept for"))
	case outside(*out):
		return fail(errors.New("--out must be a folder inside the project, given relative to it"))
	case *header != "" && (outside(*header) || !strings.EqualFold(filepath.Ext(*header), ".h")):
		return fail(errors.New("--learned-header must be a .h file inside the project, given relative to it"))
	case *header != "" && len(*learnFrom) == 0:
		return fail(errors.New("--learned-header takes its declarations from --learn, which was not given"))
	}
	cfg, list, err := c.loadForSources(stderr, *flagsFile)
	if err != nil {
		return fail(err)
	}
	if err := os.MkdirAll(filepath.Dir(*out), 0o750); err != nil {
		return fail(err)
	}
	if err := os.Mkdir(*out, 0o750); err != nil {
		return fail(fmt.Errorf("--out: %w (each run writes a new folder)", err))
	}
	s := &sweeper{
		in:  keepInput{cfg: cfg, list: list, jobs: *jobs, floor: leastFloor, runner: runner},
		out: filepath.ToSlash(filepath.Clean(*out)), forSet: searchArgs(args), seed: *seed, any: *anyMeaning,
		stdout: stdout, stderr: stderr, shared: map[string]bool{}, outcome: map[uint32]int{},
	}
	var draftPaths []string
	if len(*drafts) > 0 {
		if draftPaths, err = s.takeDrafts(*drafts); err != nil {
			return fail(err)
		}
	}
	for pass := 1; pass <= *passes; pass++ {
		written, code, err := s.pass(pass, draftPaths)
		if err != nil {
			return fail(err)
		}
		if code != 0 {
			return code
		}
		draftPaths = nil
		// With every rewrite in play another seed is another walk, which is worth taking.
		if written == 0 && !s.any {
			break
		}
	}
	if *header != "" {
		// Ctrl-C is held while an entry is in the header unchecked, so that it can be taken out again.
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		if err := s.learnInto(ctx, filepath.ToSlash(filepath.Clean(*header)), *learnFrom); err != nil {
			return fail(err)
		}
	}
	count := map[int]int{}
	for _, o := range s.outcome {
		count[o]++
	}
	_, _ = fmt.Fprintf(stdout, "sweep: %d newly match, %d came nearer, %d first attempts; %d files hold more than one "+
		"function and were left\n", count[wroteMatch], count[wroteNearer], count[wroteFirst], len(s.shared))
	return 0
}

// outside reports whether path may lie outside the project: it is empty, absolute, goes up out of the project or, on
// Windows, is rooted, drive-relative or a device name.
func outside(path string) bool {
	return !filepath.IsLocal(path)
}

// searchArgs is args without the flags that are sweep's own.
func searchArgs(args []string) []string {
	var out []string
	for i := 0; i < len(args); i++ {
		name, _, joined := strings.Cut(strings.TrimLeft(args[i], "-"), "=")
		takes, own := sweepOwn[name]
		if !own || !strings.HasPrefix(args[i], "-") {
			out = append(out, args[i])
			continue
		}
		if takes && !joined {
			i++
		}
	}
	return out
}

// takeDrafts lists the drafts that may be swept and notes which functions they describe.
func (s *sweeper) takeDrafts(folders []string) ([]string, error) {
	paths, err := sourcesOf(folders)
	if err != nil {
		return nil, err
	}
	s.only = map[uint32]bool{}
	var taken []string
	approximated := 0
	for _, path := range paths {
		a := readAttempt(s.in.list, path)
		if foreign.Approximated(a.text) {
			approximated++
			continue
		}
		taken = append(taken, path)
		if a.ready() {
			s.only[a.fn.Address] = true
		}
	}
	if approximated > 0 {
		_, _ = fmt.Fprintf(s.stdout, "%d drafts are marked approximated and are not taken\n", approximated)
	}
	return taken, nil
}

// pass is one round. The drafts are kept first; then each function in turn is searched and what came of it is kept before
// the next is begun, so that a run which is stopped keeps what it had done. It returns how many sources were written.
func (s *sweeper) pass(n int, drafts []string) (written, code int, err error) {
	var starts []*attempt
	if len(drafts) > 0 {
		decisions, err := s.decide(drafts, false)
		if err != nil {
			return 0, 0, err
		}
		for _, d := range decisions {
			if d.written {
				written++
			}
			if a := s.startOf(d); a != nil {
				starts = append(starts, a)
			}
		}
	} else {
		starts = s.starts()
	}
	for i, a := range starts {
		more, code, err := s.work(n, a)
		if err != nil || code != 0 {
			return 0, code, err
		}
		written += more
		_, _ = fmt.Fprintf(s.stdout, "sweep: pass %d, %d of %d done (%s 0x%08x): %s; %d newly match so far\n",
			n, i+1, len(starts), a.fn.Name, a.fn.Address, outcomeWord[s.outcome[a.fn.Address]], s.matching())
	}
	return written, 0, nil
}

// work searches one function from a and keeps what came of it.
func (s *sweeper) work(n int, a *attempt) (written, code int, err error) {
	tag := fmt.Sprintf("-0x%08x", a.fn.Address)
	accepted, nearest, code, err := s.search(n, tag, []*attempt{a}, !s.any)
	if err != nil || code != 0 {
		return 0, code, err
	}
	if s.any {
		// What every rewrite found is kept only where it matches.
		more, err := s.decide(accepted, true)
		if err != nil {
			return 0, 0, err
		}
		if len(nearest) > 0 {
			in := s.in
			in.paths = nearest
			if err := listUnsure(in, s.stdout, s.stderr); err != nil {
				return 0, 0, err
			}
		}
		return writes(more), 0, nil
	}
	kept, err := s.decide(append(accepted, nearest...), false)
	if err != nil {
		return 0, 0, err
	}
	// What the meaning-keeping walk did not match is walked again with every rewrite, for exact matches alone, from
	// what was just kept where something was.
	if s.outcome[a.fn.Address] == wroteMatch || a.size() == 0 {
		return writes(kept), 0, nil
	}
	for _, d := range kept {
		if d.written {
			a = readAttempt(s.in.list, filepath.ToSlash(filepath.Clean(d.best.listed)))
		}
	}
	if !a.ready() || a.size() == 0 {
		return writes(kept), 0, nil
	}
	if accepted, _, code, err = s.search(n, tag+"any", []*attempt{a}, false); err != nil || code != 0 {
		return 0, code, err
	}
	more, err := s.decide(accepted, true)
	return writes(kept) + writes(more), 0, err
}

func writes(decisions []keepDecision) (n int) {
	for _, d := range decisions {
		if d.written {
			n++
		}
	}
	return n
}

// matching is how many functions this run has newly matched.
func (s *sweeper) matching() (n int) {
	for _, o := range s.outcome {
		if o == wroteMatch {
			n++
		}
	}
	return n
}

// decide keeps the best of paths, notes what was written and returns every decision.
func (s *sweeper) decide(paths []string, exact bool) ([]keepDecision, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	in := s.in
	in.paths, in.exact, in.quiet = paths, exact, true
	decisions, err := keepSources(in, s.stdout, s.stderr)
	if err != nil {
		return nil, err
	}
	for _, d := range decisions {
		if !d.written {
			continue
		}
		o := wroteFirst
		switch {
		case d.best.matches():
			o = wroteMatch
		case d.kept != nil:
			o = wroteNearer
		}
		s.outcome[d.address] = max(s.outcome[d.address], o)
	}
	return decisions, nil
}

// starts is the kept source of each open function, which search begins from.
func (s *sweeper) starts() []*attempt {
	var out []*attempt
	seen := map[uint32]bool{}
	for _, fn := range s.in.list {
		if seen[fn.Address] || s.only != nil && !s.only[fn.Address] {
			continue
		}
		if _, err := os.Stat(fn.Source); err != nil {
			continue
		}
		a := readAttempt(s.in.list, filepath.ToSlash(filepath.Clean(fn.Source)))
		if !a.ready() || a.fn.Address != fn.Address || a.state != "OPEN" || foreign.Approximated(a.text) {
			continue
		}
		seen[fn.Address] = true
		if shared(s.in.list, a) {
			s.shared[a.path] = true
			continue
		}
		out = append(out, a)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].fn.Address < out[j].fn.Address })
	return out
}

// startOf is where the search of a drafted function begins: the draft keep would take, else the source already kept,
// else the nearest draft however far. It is nil when there is nothing to search for.
func (s *sweeper) startOf(d keepDecision) *attempt {
	for _, a := range []*attempt{d.kept, d.best} {
		if a != nil && a.ready() && shared(s.in.list, a) {
			s.shared[a.listed] = true
			return nil
		}
	}
	switch {
	case d.kept != nil && (!d.kept.ready() || d.kept.state == "MATCH" || d.kept.matches()):
		return nil
	case d.best != nil && d.best.matches():
		return nil
	case d.replace:
		return d.best
	case d.kept != nil:
		return d.kept
	case d.best != nil:
		return d.best
	}
	return d.group[0]
}

// search runs search from the starting sources, with --keep-meaning when asked, in folders under s.out named after the
// round and tag, and returns what it wrote, with the notes of each start carried over.
func (s *sweeper) search(n int, tag string, starts []*attempt, keepMeaning bool) (accepted, nearest []string, code int, err error) {
	folder := fmt.Sprintf("%s/start%d%s", s.out, n, tag)
	if err := os.Mkdir(folder, 0o750); err != nil {
		return nil, nil, 0, err
	}
	var list strings.Builder
	notes := map[string]string{}
	for _, a := range starts {
		size := a.size()
		if size == 0 {
			_, _ = fmt.Fprintf(s.stdout, "%s: its header declares no size=, so it is not searched\n", a.path)
			continue
		}
		flags, err := startFlags(s.in.cfg, a)
		if err != nil {
			_, _ = fmt.Fprintf(s.stdout, "%s: not searched: %s\n", a.path, oneLine(err.Error()))
			continue
		}
		name := a.fn.Name + gate.SourceExt(a.path)
		if err := os.WriteFile(folder+"/"+name, a.text, 0o600); err != nil {
			return nil, nil, 0, err
		}
		notes[name] = string(a.text)
		symbol := a.fn.Symbol
		if symbol == "" {
			symbol = a.fn.Name
		}
		fmt.Fprintf(&list, "[[function]]\nname = %q\nsymbol = %q\nsource = %q\naddress = %q\nsize = %d\nflags = %q\n\n",
			a.fn.Name, symbol, folder+"/"+name, a.fn.AddressText, size, flags)
	}
	if len(notes) == 0 {
		return nil, nil, 0, nil
	}
	file := fmt.Sprintf("%s/open%d%s.toml", s.out, n, tag)
	if err := os.WriteFile(file, []byte(list.String()), 0o600); err != nil {
		return nil, nil, 0, err
	}
	found := fmt.Sprintf("%s/pass%d%s", s.out, n, tag)
	args := append(append([]string{}, s.forSet...), "--functions", file, "--out", found, "--seed", strconv.Itoa(s.seed+n-1))
	if keepMeaning {
		args = append(args, "--keep-meaning")
	}
	if code := runSearch(args, s.stdout, s.stderr, s.in.runner); code != 0 {
		return nil, nil, code, nil
	}
	if accepted, err = carry(found+"/accepted", notes); err != nil {
		return nil, nil, 0, err
	}
	nearest, err = carry(found+"/nearest", notes)
	return accepted, nearest, 0, err
}

// startFlags is the switch set a source is compiled with: the override file's, else its header's, else the list's.
func startFlags(cfg gate.Config, a *attempt) (string, error) {
	if cfg.Flags != nil {
		return *cfg.Flags, nil
	}
	var flags string
	var found bool
	var err error
	if cfg.Compiler != "" {
		flags, found, err = gate.HeaderFlagsFor(a.text, cfg.Compiler, cfg.ObjFormat)
	} else {
		flags, found, err = gate.HeaderFlags(a.text, cfg.ObjFormat)
	}
	if err != nil || found {
		return flags, err
	}
	return a.fn.Flags, nil
}

// carry lists the sources search wrote into a folder and gives each the notes of the source it started from.
func carry(folder string, started map[string]string) ([]string, error) {
	entries, err := os.ReadDir(folder)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range entries {
		old, ok := started[e.Name()]
		if !ok {
			continue
		}
		path := folder + "/" + e.Name()
		fresh, err := os.ReadFile(path) //nolint:gosec // G304: a source this run wrote
		if err != nil {
			return nil, err
		}
		// the name is one of this run's own drafts in its own folder
		if err := os.WriteFile(path, []byte(withNotes(string(fresh), old)), 0o600); err != nil { //nolint:gosec // G703: ours
			return nil, err
		}
		out = append(out, path)
	}
	return out, nil
}

// withNotes adds to a search's result the comment lines at the head of the source it started from that it lacks: what
// was tried and what was guessed. A search writes its result without them. A line the gate would read as a declaration is
// left out.
func withNotes(fresh, old string) string {
	// A guessed name stays with the function: the search may have dropped its marker.
	if names, err := headers.Names(old); err == nil {
		for _, n := range names {
			if renamed, err := headers.Rename(fresh, n); err == nil {
				fresh = renamed
			}
		}
	}
	var notes []string
	for i, line := range strings.Split(strings.ReplaceAll(old, "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(line, "//") {
			break
		}
		if i == 0 || noteToken.MatchString(line) || strings.HasPrefix(line, "// SYMBOL:") ||
			strings.HasPrefix(line, "// OPEN:") || strings.HasPrefix(line, "// DISTANCE ") || headers.IsMarker(line) ||
			strings.Contains(fresh, line+"\n") {
			continue
		}
		notes = append(notes, line)
	}
	if len(notes) == 0 {
		return fresh
	}
	head, rest, _ := strings.Cut(fresh, "\n")
	return head + "\n" + strings.Join(notes, "\n") + "\n" + rest
}

// listUnsure names each near miss that keep would take, and writes nothing: a rewrite that may change meaning can come
// nearer with code that does something else, so a person reads it first.
func listUnsure(in keepInput, stdout, stderr io.Writer) error {
	in.dry = true
	decisions, err := keepSources(in, io.Discard, stderr)
	if err != nil {
		return err
	}
	for _, d := range decisions {
		if d.replace && !d.best.matches() {
			_, _ = fmt.Fprintf(stdout, "%s: read before keeping, 0x%08x %s\n", d.best.path, d.address, d.verdict)
		}
	}
	return nil
}
