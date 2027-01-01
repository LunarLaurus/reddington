package x86gate

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/census"
	"reddington/internal/adapters/x86/distance"
	"reddington/internal/adapters/x86/draft"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/textlint"
	"reddington/internal/csrc"
	"reddington/internal/learn"
	"reddington/internal/permute"
	"reddington/internal/settings"
)

// movedNote is the line under the header of a source whose function is equal apart from where its blocks lie.
const movedNote = "// OPEN: blocks moved after linking. SAME-MOVED with --moved-blocks.\n"

// runSearch rewrites the drafts of a function list until the compiler turns one into the target's code. It writes each
// solved function to <out>/accepted, the nearest spelling of the others to <out>/nearest, and a row for every function
// to <out>/search.csv. The gate decides: a source is accepted only when Check, on the file as written, says SAME, or
// SAME-MOVED with --moved-blocks, with nothing masked.
func runSearch(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fs := flag.NewFlagSet("reddington-x86gate search", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	c := addCommon(fs)
	table := c.pathFlag(settings.X86Table)
	out := c.pathFlag(settings.X86Out)
	tries := c.set.Int(settings.X86Tries)
	also := c.set.List(settings.X86Also)
	furthest := c.set.Int(settings.X86Furthest)
	depth := c.set.Int(settings.X86Depth)
	keepMeaning := c.set.Bool(settings.X86KeepMeaning)
	seed := c.set.Int(settings.X86Seed)
	shake := c.set.Int(settings.X86Shake)
	near := c.set.Int(settings.X86Close)
	shard := c.set.String(settings.X86Shard)
	learnFrom := c.set.List(settings.X86Learn)
	more := c.set.List(settings.X86DraftDirs)
	hold := c.set.List(settings.X86Hold)
	fail := func(err error) int { return usageError(stderr, "search: "+err.Error()) }
	if err := parse(fs, args, c, namedFlag{"--out", out}); err != nil {
		return fail(err)
	}
	part, parts, err := parseShard(*shard)
	// A shake that is not the default came from the flag or from REDDINGTON_X86GATE_SHAKE: the setting has no settings
	// file key, so those are its only two sources.
	shakeGiven := c.set.Source(settings.X86Shake.Key) != "default"
	switch {
	case err != nil:
		return fail(err)
	case *depth > 0 && shakeGiven && *shake > 0:
		return fail(fmt.Errorf("--depth and --shake exclude each other, whether --shake is given as a flag or as " +
			"REDDINGTON_X86GATE_SHAKE: --depth tries every change in order, in place of the random search that " +
			"--shake carries on after; give one of them, or --shake 0"))
	case *c.maxMasked != 0:
		return fail(fmt.Errorf("only --max-masked 0 is searched for"))
	case *tries < 1 || *furthest < 0:
		return fail(fmt.Errorf("--tries must be 1 or more and --furthest 0 or more"))
	case *shake < 0 || *near < 0:
		return fail(fmt.Errorf("--shake and --close must be 0 or more"))
	}
	o := permute.Options{Seed: int64(*seed), Tries: *tries, Furthest: float64(*furthest), Shake: *shake, Close: float64(*near), Loose: loose,
		KeepMeaning: *keepMeaning}
	*c.fromNames = true
	cfg, fns, err := c.load(stderr)
	if err != nil {
		return fail(err)
	}
	starts, err := functionStarts(cfg.Target, *table, fns)
	if err != nil {
		return fail(err)
	}
	held, err := heldRanges(*hold)
	if err != nil {
		return fail(err)
	}
	// The sources and headers are read before the working directory changes.
	work := draftsOf(slices.DeleteFunc(slices.Clone(fns), func(f gate.Function) bool { return held.has(f.Address) }),
		projectOf(*c.functions))
	// Before the learning, so that the further drafts are taught too.
	extra, err := addDrafts(work, *more)
	if err != nil {
		return fail(err)
	}
	if len(*learnFrom) > 0 {
		learned, err := learn.Load(*learnFrom)
		if err != nil {
			return fail(err)
		}
		teach(work, learned)
	}
	headers, err := readHeaders(*c.includeDirs)
	if err != nil {
		return fail(err)
	}
	for _, w := range work {
		w.known = headers.types
		if w.other != nil {
			w.other.known = headers.types
		}
	}
	if gate.Segmented(cfg.Target) {
		if len(*c.includeDirs) > 0 {
			return fail(fmt.Errorf("a source that includes the project's headers is not supported for a 16-bit program"))
		}
		return search16(cfg, work, extra, runner, *out, o, *depth, *also, part, parts, stdout, stderr)
	}
	back, err := enterWork(&cfg, *out, "accepted", "nearest")
	if err != nil {
		return fail(err)
	}
	defer back()
	if err := headers.copyHere(); err != nil {
		return fail(err)
	}
	v, err := gate.NewVariants(cfg, runner)
	if err != nil {
		return fail(err)
	}
	dialect := lift.DialectFor(cfg.Compiler)
	var report strings.Builder
	report.WriteString("address,size,verdict,first,best,tried,flags,file,left\n")
	same, moved, open := 0, 0, 0
	total := map[string]permute.Record{}
	faults := map[string][]string{}
	for i, w := range work {
		if i%parts != part {
			continue
		}
		res, w, err := searchBoth(w, func(w *drafts) (searched, error) {
			return searchOne(cfg, v, w, starts, runner, o, *also, dialect, *depth)
		})
		if err != nil {
			return fail(err)
		}
		_, _ = fmt.Fprintf(stdout, "%s 0x%08x %d %s %s; distance %.1f to %.1f, %d spellings\n", w.fn.Name, w.fn.Address, w.fn.Size,
			res.word, res.detail, res.first, res.best, res.tried)
		for name, n := range res.rewrites {
			total[name] = total[name].Add(n)
		}
		file := ""
		if res.source != "" {
			folder := "accepted"
			switch res.word {
			case "SAME":
				same++
			case "SAME-MOVED":
				moved++
			default:
				folder = "nearest"
			}
			file = folder + "/" + w.fn.Name + gate.SourceExt(w.fn.Source)
			if err := os.WriteFile(filepath.Join("..", filepath.FromSlash(file)), []byte(res.source), 0o644); err != nil { //nolint:gosec // G306: a source
				return fail(err)
			}
		}
		if res.word != "SAME" && res.word != "SAME-MOVED" {
			open++
			if res.left != "" {
				fault := faultOf(res.left)
				faults[fault] = append(faults[fault], fmt.Sprintf("0x%08x", w.fn.Address))
				if err := os.WriteFile(filepath.Join("..", "faults.csv"), []byte(faultTable(faults)), 0o644); err != nil { //nolint:gosec // G306: a report
					return fail(err)
				}
			}
		}
		fmt.Fprintf(&report, "0x%08x,%d,%s,%.1f,%.1f,%d,%s,%s,%s\n", w.fn.Address, w.fn.Size, res.word, res.first, res.best, res.tried,
			csvField(res.flags), file, csvField(res.left))
		// Written as it goes, so that a run which is stopped leaves what it found.
		if err := os.WriteFile(filepath.Join("..", "search.csv"), []byte(report.String()), 0o644); err != nil { //nolint:gosec // G306: a report
			return fail(err)
		}
	}
	if err := os.WriteFile(filepath.Join("..", "rewrites.csv"), []byte(rewritesTable(total)), 0o644); err != nil { //nolint:gosec // G306: a report
		return fail(err)
	}
	// With nothing open there are no faults, and the file says so with its header, as nearmiss's does.
	faultsPath := filepath.Join("..", "faults.csv")
	err = os.WriteFile(faultsPath, []byte(faultTable(faults)), 0o644) //nolint:gosec // G306: a report
	if err != nil {
		return fail(err)
	}
	line := fmt.Sprintf("%d functions searched: %d SAME", same+moved+open, same)
	if *c.movedBlocks {
		line += fmt.Sprintf(", %d SAME-MOVED", moved)
	}
	_, _ = fmt.Fprintf(stdout, "%s, %d still open\n", line, open)
	return 0
}

// rewritesTable is a row for each rewrite, the one that came nearer most often first.
func rewritesTable(total map[string]permute.Record) string {
	names := make([]string, 0, len(total))
	for name := range total {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		a, b := total[names[i]], total[names[j]]
		if x, y := a.Nearer*b.Tried, b.Nearer*a.Tried; x != y {
			return x > y
		}
		return names[i] < names[j]
	})
	var b strings.Builder
	b.WriteString("rewrite,tried,nearer,kept\n")
	for _, name := range names {
		n := total[name]
		fmt.Fprintf(&b, "%s,%d,%d,%d\n", name, n.Tried, n.Nearer, n.Kept)
	}
	return b.String()
}

// depthBeam is how many of the nearest spellings --depth goes on from.
const depthBeam = 12

// maxEndless is how many compiles of one function may run into the time limit before it is given up: with some functions
// nearly every spelling sends the compiler into an endless loop.
const maxEndless = 12

// drafts is a function and the sources to start from, all in one language.
type drafts struct {
	fn     gate.Function
	texts  []string
	faults []string
	known  []string // the type names of the project's headers
	other  *drafts  // the drafts in the other language, which compile differently
}

// files reads the drafts of one function, when its turn comes: a list can hold tens of thousands of them.
func (w *drafts) files() []*csrc.File {
	var out []*csrc.File
	for _, t := range w.texts {
		f, err := csrc.ParseWith(t, w.known)
		if err != nil {
			w.faults = append(w.faults, err.Error())
			continue
		}
		f.Lead = nil // the header and the notes are written again
		out = append(out, f)
		// A draft with gotos also starts from its spelling without them, which does the same.
		if g := permute.Unjump(f); permute.Jumps(g) < permute.Jumps(f) {
			out = append(out, g)
		}
	}
	return out
}

// draftsOf reads the sources of a list, the smallest function first. Entries with the same address are drafts of one
// function; those of each language are kept apart, and the first one's name and switches are used.
func draftsOf(fns []gate.Function, project string) []*drafts {
	at := map[uint32]*drafts{}
	var out []*drafts
	for _, fn := range fns {
		w := at[fn.Address]
		if w == nil {
			w = &drafts{fn: fn}
			at[fn.Address] = w
			out = append(out, w)
		} else if gate.SourceExt(fn.Source) != gate.SourceExt(w.fn.Source) {
			if w.other == nil {
				w.other = &drafts{fn: fn}
			}
			w = w.other
		}
		raw, err := os.ReadFile(fn.Source)
		if errors.Is(err, fs.ErrNotExist) && project != "" && filepath.IsLocal(fn.Source) {
			raw, err = os.ReadFile(filepath.Join(project, fn.Source)) //nolint:gosec // G304: a source the list names, inside its project
		}
		if err != nil {
			w.faults = append(w.faults, err.Error())
			continue
		}
		w.texts = append(w.texts, string(raw))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].fn.Size < out[j].fn.Size })
	return out
}

// projectOf is the folder of the project whose .reddington folder holds list, or "" for a list that lies elsewhere.
func projectOf(list string) string {
	if dir := filepath.Dir(list); filepath.Base(dir) == ".reddington" {
		return filepath.Dir(dir)
	}
	return ""
}

// addresses are ranges a run leaves alone.
type addresses []textlint.Range

func heldRanges(texts []string) (addresses, error) {
	var out addresses
	for _, text := range texts {
		r, ok := parseRange(text)
		if !ok {
			return nil, fmt.Errorf("--hold %q is not LOW-HIGH in hexadecimal", text)
		}
		out = append(out, r)
	}
	return out, nil
}

func (a addresses) has(address uint32) bool {
	return slices.ContainsFunc(a, func(r textlint.Range) bool { return uint64(address) >= r.Low && uint64(address) < r.High })
}

// addDrafts gives each listed function the drafts further folders hold under its name, and returns the headers beside
// them, which a spelling compiled in the scratch folder needs. A folder that is not there is an error.
func addDrafts(work []*drafts, dirs []string) (map[string][]byte, error) {
	headers := map[string][]byte{}
	for _, dir := range dirs {
		if _, err := os.Stat(dir); err != nil {
			return nil, err
		}
		found, err := filepath.Glob(filepath.Join(dir, "*.h"))
		if err != nil {
			return nil, err
		}
		for _, h := range found {
			raw, err := os.ReadFile(h) //nolint:gosec // G304: a header beside a draft the caller names
			if err != nil {
				return nil, err
			}
			headers[filepath.Base(h)] = raw
		}
		for _, w := range work {
			raw, err := os.ReadFile(filepath.Join(dir, filepath.Base(w.fn.Name)+".c")) //nolint:gosec // G304: a draft of the folder the caller names
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return nil, err
			}
			w.texts = append(w.texts, string(raw))
		}
	}
	return headers, nil
}

// lineOf says which line the instruction at an offset comes from: the last line that begins at or before it.
func lineOf(lines []object.Line) func(int) int {
	if len(lines) == 0 {
		return nil
	}
	return func(at int) int {
		line, from := 0, -1
		for _, l := range lines {
			if o := int(l.Offset); o <= at && o >= from {
				line, from = l.Line, o
			}
		}
		return line
	}
}

// nearestSet is the switch set under which the first drafts come nearest to the target. The first set stays unless another one is
// clearly better: most of a program is built alike, and a draft's own faults move the distance too.
func nearestSet(sets []string, files []*csrc.File, measure func(set, text string) (float64, bool, error)) (string, error) {
	best, least := sets[0], -1.0
	for i, set := range sets {
		near := -1.0
		for _, f := range files[:min(len(files), 2)] {
			d, ok, err := measure(set, f.String())
			if err != nil {
				return "", err
			}
			if ok && (near < 0 || d < near) {
				near = d
			}
		}
		if near >= 0 && (least < 0 || near < least-2 && near < 0.8*least) {
			best, least = set, near
		}
		if i == 0 && least >= 0 && least < 1 {
			break
		}
	}
	return best, nil
}

// nearly is the distance up to which a function is worth trying below headers.
const nearly = 8

// loose is how much further off than the nearest spelling another one may be for the search to make all its changes
// too: a change that comes first of two often looks worse until the second is made.
const loose = 6

type searched struct {
	word, detail, source string
	left                 string
	flags                string
	rewrites             map[string]permute.Record
	first, best          float64
	tried                int
	renamed              bool // a parameter has another type than the draft's, so the pinned symbol no longer holds
}

// searchBoth searches the drafts of each language until one is equal, and gives the nearer result with the drafts it
// came from, whose name and extension it is written under.
func searchBoth(w *drafts, search func(*drafts) (searched, error)) (searched, *drafts, error) {
	res, err := search(w)
	if err != nil || w.other == nil || res.equal() {
		return res, w, err
	}
	next, err := search(w.other)
	if err != nil {
		return searched{}, w, err
	}
	tried, rewrites := res.tried+next.tried, map[string]permute.Record{}
	for _, m := range []map[string]permute.Record{res.rewrites, next.rewrites} {
		for name, n := range m {
			rewrites[name] = rewrites[name].Add(n)
		}
	}
	if next.equal() || next.source != "" && (res.source == "" || next.best < res.best) {
		res, w = next, w.other
	}
	res.tried, res.rewrites = tried, rewrites
	return res, w, nil
}

func (s searched) equal() bool { return s.word == "SAME" || s.word == "SAME-MOVED" }

func searchOne(cfg gate.Config, v *gate.Variants, w *drafts, starts map[uint32]bool, runner gate.Runner, o permute.Options,
	also []string, dialect lift.Dialect, depth int) (searched, error) {
	files := w.files()
	if len(files) == 0 {
		return searched{word: "REFUSED", flags: w.fn.Flags, detail: strings.Join(w.faults, "; ")}, nil
	}
	ctx := context.Background()
	fn := w.fn
	target := distance.TargetCode(v.Image(), fn.Address, func(a uint32) bool { return starts[a] })
	before := v.Endless
	compileWith := func(fn gate.Function, texts []string) ([]permute.Compiled, error) {
		if v.Endless-before >= maxEndless {
			return nil, permute.ErrStop
		}
		done, err := v.Compile(ctx, fn, texts)
		if err != nil {
			return nil, err
		}
		out := make([]permute.Compiled, len(done))
		for i, d := range done {
			code := distance.Against{Code: distance.ObjectCode(d.Function), Target: target, Gap: len(d.Function.Bytes) - fn.Size}
			out[i] = permute.Compiled{Index: d.Index, Code: code, Line: lineOf(d.Function.Lines), Equal: func() bool {
				res := v.Judge(fn, d)
				return res.Same || res.Moved
			}, Fixed: func() []string {
				var out []string
				for _, way := range code.Named(v.Image().Contains) {
					out = append(out, renamed(texts[d.Index], way))
				}
				return out
			}}
		}
		return out, nil
	}
	if len(also) > 0 {
		set, err := nearestSet(append([]string{fn.Flags}, also...), files, func(set, text string) (float64, bool, error) {
			under := fn
			under.Flags = set
			done, err := v.Compile(ctx, under, []string{text})
			if err != nil || len(done) == 0 {
				return 0, false, err
			}
			return distance.Against{Code: distance.ObjectCode(done[0].Function), Target: target}.Distance(), true, nil
		})
		if err != nil {
			return searched{}, err
		}
		fn.Flags = set
	}
	compile := func(texts []string) ([]permute.Compiled, error) { return compileWith(fn, texts) }
	o.Seed, o.Batch = o.Seed^int64(fn.Address), v.Batch
	if raw, err := v.Image().ReadAt(fn.Address, fn.Size); err == nil && dialect.DeadJumpIn(raw) {
		o.Also = dialect.Endings
	}
	var res permute.Result
	var err error
	if depth > 0 {
		res, err = permute.ByDepth(o, files, compile, depthBeam, depth)
	} else {
		res, err = permute.Search(o, files, compile)
	}
	if err != nil {
		return searched{}, err
	}
	if o.KeepMeaning && !res.Found && res.Source != "" {
		if res, err = simplified(res, compile); err != nil {
			return searched{}, err
		}
	}
	s := searched{word: "DIFFERENT", rewrites: res.Rewrites, flags: fn.Flags, first: res.First, best: res.Best, tried: res.Tried, left: res.Left, detail: "no equal spelling found"}
	if res.Source == "" {
		s.detail = "no draft compiles"
		return s, nil
	}
	if why := notSearched(res, o, depth); why != "" {
		s.detail = why
	}
	text := res.Source
	// A parameter declared with another type gives a member or C++ function another decorated name, which the draft's pinned
	// one no longer names. The judgement is then by the address alone.
	if otherParams(files, text, w.known) && strings.HasPrefix(fn.Symbol, "?") {
		fn.Symbol, s.renamed = "", true
	}
	if res.Found {
		f, err := csrc.ParseWith(text, w.known)
		if err != nil {
			return searched{}, err
		}
		o.Tries = min(o.Tries, 300)
		if text, err = permute.Shorten(o, f, compile); err != nil {
			return searched{}, err
		}
	}
	contexts := v.Contexts
	if !res.Found && res.Best > nearly {
		contexts = nil
	}
	verdict, text, err := settle(cfg, fn, text, contexts, runner)
	if len(v.Contexts) > 0 && !equal(verdict) && res.Best <= nearly {
		// The spellings were compiled together, each with the ones before it in front, so one that was equal there or nearly
		// so can be equal below its headers.
		near := append([]string{res.Source}, res.Near...)
		for i, other := range near[:min(len(near), 5)] {
			if other == text {
				continue
			}
			contexts := v.Contexts
			if i > 0 || !res.Found { // each set costs a compile, and the first few settle nearly every tie
				contexts = contexts[:min(len(contexts), 6)]
			}
			got, with, bad := settle(cfg, fn, other, contexts, runner)
			if bad == nil && equal(got) {
				verdict, text, err = got, with, nil
				break
			}
		}
	}
	var refused *gate.CompileError
	if errors.As(err, &refused) { // one source must not end the search of all the others
		s.detail, s.source = "the nearest spelling compiles only among others: "+errorIn(refused.Output), sourceHeader(fn, "OPEN")+text
		return s, nil
	}
	if err != nil {
		return searched{}, err
	}
	if !verdict.Same && !verdict.Moved {
		other, at, ok, err := sweep(dialect, text, fn, dialect.Switches(), max(v.Batch, 1), compileWith)
		if err != nil && !errors.Is(err, permute.ErrStop) {
			return searched{}, err
		}
		if ok {
			again, err := checkText(cfg, at, other, runner)
			if err != nil {
				return searched{}, err
			}
			if again.Same && again.Masked == 0 {
				verdict, text, fn = again, other, at
			}
		}
	}
	state, note := "OPEN", ""
	switch {
	case verdict.Same && verdict.Masked == 0:
		s.left = ""
		s.word, s.detail, state = "SAME", verdict.Reason, "MATCH"
	case verdict.Moved:
		s.left = ""
		s.word, s.detail, note = "SAME-MOVED", verdict.Reason, movedNote
	case res.Found:
		s.detail = "the search took it for equal, the gate did not: " + verdict.Reason
	}
	if s.renamed && s.word != "DIFFERENT" {
		s.detail += "; a parameter type changed, so its symbol and any caller must follow"
	}
	s.source = sourceHeader(fn, state) + note + text
	return s, nil
}

// notSearched says why a search that found nothing equal tried no rewrite at all: the nearest draft lies beyond --furthest,
// the largest distance the search starts from. Without it the line reads as if spellings had been tried. It is empty when
// the search did run, and for a search by depth, which does not use the limit.
func notSearched(res permute.Result, o permute.Options, depth int) string {
	if depth > 0 || res.Found || res.First <= o.Furthest {
		return ""
	}
	return fmt.Sprintf("not searched: the nearest draft is %.1f from the target, beyond --furthest %g", res.First, o.Furthest)
}

// simplified takes the junk out of the nearest spelling, and keeps the result when it is no further from the target.
func simplified(res permute.Result, compile permute.Compile) (permute.Result, error) {
	f, err := csrc.Parse(res.Source)
	if err != nil {
		return res, nil // a nearest spelling the reader cannot take back stays as it is
	}
	g, changed := permute.Simplify(f)
	if !changed {
		return res, nil
	}
	done, err := compile([]string{g.String()})
	if err != nil {
		return res, err
	}
	if len(done) == 1 && done[0].Code.Distance() <= res.Best {
		res.Source, res.Best = g.String(), done[0].Code.Distance()
	}
	return res, nil
}

// errorIn is the first line of a compiler's output that tells of an error.
func errorIn(output string) string {
	for _, l := range strings.Split(output, "\n") {
		if strings.Contains(strings.ToLower(l), "error") {
			return strings.TrimSpace(l)
		}
	}
	return "it did not say why"
}

// sourceHeader is the line above a function that names it: its address, its state, its switches and its size.
func sourceHeader(fn gate.Function, state string) string {
	return fmt.Sprintf("// 0x%08x %s flags=%s size=%d\n", fn.Address, state, fn.Flags, fn.Size)
}

// checkText runs the whole gate on a source, from a file in the working directory.
func checkText(cfg gate.Config, fn gate.Function, text string, runner gate.Runner) (gate.Verdict, error) {
	file := "candidate" + gate.SourceExt(fn.Source)
	if err := os.WriteFile(file, []byte(sourceHeader(fn, "OPEN")+text), 0o600); err != nil {
		return gate.Verdict{}, err
	}
	cfg.Function = fn
	cfg.Function.Source = file
	return gate.Check(context.Background(), cfg, runner)
}

func parseShard(s string) (part, parts int, err error) {
	a, b, ok := strings.Cut(s, "/")
	if ok {
		part, err = strconv.Atoi(a)
	}
	if ok && err == nil {
		parts, err = strconv.Atoi(b)
	}
	if !ok || err != nil || parts < 1 || part < 0 || part >= parts {
		return 0, 0, fmt.Errorf("--shard %q is not i/n with i from 0 to n-1", s)
	}
	return part, parts, nil
}

// functionStarts is the set of addresses where a function is known to begin: the list's and the table's, without the
// addresses of the table that are blocks of other functions.
func functionStarts(target, table string, fns []gate.Function) (map[uint32]bool, error) {
	starts := map[uint32]bool{}
	for _, f := range fns {
		starts[f.Address] = true
	}
	if table == "" {
		return starts, nil
	}
	data, err := os.ReadFile(target) //nolint:gosec // G304: the target the caller names
	if err != nil {
		return nil, err
	}
	img, err := pe.Parse(data)
	if err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(table) //nolint:gosec // G304: the table the caller names
	if err != nil {
		return nil, err
	}
	rows, err := census.ReadTable(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", table, err)
	}
	addresses := make([]uint32, len(rows))
	for i, r := range rows {
		addresses[i] = r.Address
	}
	addresses, _ = draft.Functions(img, addresses)
	for _, a := range addresses {
		starts[a] = true
	}
	return starts, nil
}

// enterWork makes the output folder with the folders named, and a scratch folder inside it that becomes the working
// directory: the gate compiles only what lies there. It makes the configuration's paths absolute first. The function it
// returns goes back and removes the scratch folder.
func enterWork(cfg *gate.Config, out string, folders ...string) (func(), error) {
	if _, err := os.Stat(out); err == nil {
		return nil, fmt.Errorf("%s exists; each run writes a new folder", out)
	}
	paths := []*string{&cfg.Target, &cfg.CompilerDir}
	if strings.ContainsAny(cfg.CompilerProgram, `/\`) {
		paths = append(paths, &cfg.CompilerProgram)
	}
	for _, p := range paths {
		abs, err := filepath.Abs(*p)
		if err != nil {
			return nil, err
		}
		*p = abs
	}
	dir, err := filepath.Abs(out)
	if err != nil {
		return nil, err
	}
	for _, f := range append([]string{"work"}, folders...) {
		if err := os.MkdirAll(filepath.Join(dir, f), 0o750); err != nil {
			return nil, err
		}
	}
	back, err := os.Getwd()
	if err != nil {
		return nil, err
	}
	if err := os.Chdir(filepath.Join(dir, "work")); err != nil {
		return nil, err
	}
	return func() {
		_ = os.Chdir(back)
		_ = os.RemoveAll(filepath.Join(dir, "work"))
	}, nil
}

// otherParams says whether the parameter types of text are those of none of the drafts.
func otherParams(drafts []*csrc.File, text string, known []string) bool {
	params := func(f *csrc.File) string {
		var types []string
		for _, p := range f.Func.Params {
			types = append(types, p.Type)
		}
		return strings.Join(types, ",")
	}
	found, err := csrc.ParseWith(text, known)
	if err != nil {
		return false
	}
	for _, d := range drafts {
		if params(d) == params(found) {
			return false
		}
	}
	return len(drafts) > 0
}
