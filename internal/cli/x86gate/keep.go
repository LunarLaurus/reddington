package x86gate

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/foreign"
	"reddington/internal/settings"
	"reddington/internal/tools/headers"
)

// stateWord is the state word of a header line, with what comes before it.
var stateWord = regexp.MustCompile(`^(//\s*(?:0x[0-9a-fA-F]{8}|[0-9a-fA-F]{1,4}:[0-9a-fA-F]{4})\s+)(MATCH|OPEN)\b`)

// runKeep holds the rule "keep the best attempt at every function". Every source named by --candidate is gated where it
// is, and so is the source the function list keeps for each function. The best candidate of a function replaces the kept
// source only when it matches, or measures strictly nearer than the kept source, or there is no kept source and --floor
// percent (a tenth unless given) of the target's bytes are right. Nothing is written until the gate has answered, and a source headed MATCH is never
// replaced. The header of what is written says MATCH only when the gate said SAME for exactly that text, which the
// command then asks the gate once more of the file it wrote.
func runKeep(args []string, stdout, stderr io.Writer, runner gate.Runner) int {
	fl := flag.NewFlagSet("reddington-x86gate keep", flag.ContinueOnError)
	fl.SetOutput(io.Discard)
	c := addCommon(fl)
	candidates := c.set.List(settings.X86Candidate)
	note := c.set.String(settings.X86Note)
	floor := c.set.Int(settings.X86Floor)
	jobs := c.set.Int(settings.X86Jobs)
	flagsFile := c.set.String(settings.X86FlagsFile)
	addSymbols := c.set.Bool(settings.X86AddSymbols)
	libs := c.set.List(settings.X86Lib)
	table := c.set.String(settings.X86Table.WithDefault(filepath.Join("tables", "functions.csv")))
	fail := func(err error) int { return usageError(stderr, "keep: "+err.Error()) }
	if err := parse(fl, args, c); err != nil {
		return fail(err)
	}
	if len(*candidates) == 0 {
		return fail(errors.New("--candidate is required"))
	}
	if err := checkNote(*note); err != nil {
		return fail(err)
	}
	if *floor < leastFloor || *floor > 100 {
		return fail(fmt.Errorf("--floor must be from %d to 100", leastFloor))
	}
	if *addSymbols {
		if err := checkSymbolFile(*c.symbolsFile, *c.symbolsSHA); err != nil {
			return fail(err)
		}
	}
	paths, err := sourcesOf(*candidates)
	if err != nil {
		return fail(err)
	}
	cfg, list, err := c.loadForSources(stderr, *flagsFile)
	if err != nil {
		return fail(err)
	}

	in := keepInput{cfg: cfg, list: list, paths: paths, note: *note, jobs: *jobs, floor: *floor, runner: runner}
	if *addSymbols {
		in.symbols = &keepSymbols{file: *c.symbolsFile, table: *table, libs: *libs}
	}
	if _, err := keepSources(in, stdout, stderr); err != nil {
		return fail(err)
	}
	return 0
}

// keepInput is what keeping the best attempts needs.
type keepInput struct {
	cfg  gate.Config
	list []gate.Function
	// paths are the candidate sources.
	paths  []string
	note   string
	jobs   int
	floor  int
	runner gate.Runner
	// quiet leaves out the line that sums the run up, for a caller that sums up its own.
	quiet bool
	// exact writes only a candidate that matches: a source that a rewrite may have changed the meaning of is never kept
	// for being nearer.
	exact bool
	// symbols, when not nil, lets the run add proven names to the symbol file (keep --add-symbols).
	symbols *keepSymbols
	// dry gates and decides, and writes and prints nothing.
	dry bool
}

// keepSymbols is where keep --add-symbols reads its proofs and writes its entries.
type keepSymbols struct {
	file, table string
	libs        []string
}

// keepDecision is what was decided for one function.
type keepDecision struct {
	address uint32
	// best is the candidate that matches or measures nearest, or nil. kept is the source kept before the run, or nil.
	best, kept *attempt
	group      []*attempt
	// verdict is the line's words, and replace whether best is to be written.
	verdict string
	replace bool
	// written is true once best was written and passed the gate where it is.
	written bool
}

// keepSources gates the candidates of each function and its kept source, and writes over the kept source what is better.
func keepSources(in keepInput, stdout, stderr io.Writer) ([]keepDecision, error) {
	cfg, list, runner := in.cfg, in.list, in.runner
	byAddress := map[uint32][]*attempt{}
	var problems []*attempt
	for _, path := range in.paths {
		a := readAttempt(list, path)
		if a.ready() && foreign.Approximated(a.text) {
			a.problem = "it is marked approximated, and is never kept"
		}
		switch {
		case !a.ready():
			problems = append(problems, a)
		case sameFile(a.path, a.listed):
			// The kept source itself, named among the candidates by a folder that holds it.
		default:
			byAddress[a.fn.Address] = append(byAddress[a.fn.Address], a)
		}
	}
	learned := map[*attempt][]proof{}
	added := map[string]proof{}
	var decisions []keepDecision
	var written, same, nearer, first, stayed, failed int
	addresses := make([]uint32, 0, len(byAddress))
	for address := range byAddress {
		addresses = append(addresses, address)
	}
	sort.Slice(addresses, func(i, j int) bool { return addresses[i] < addresses[j] })
	if !in.dry {
		for _, p := range problems {
			_, _ = fmt.Fprintf(stdout, "%s %s\n", p.path, p.says())
		}
	}
	// The functions are gated a few at a time and each is written as soon as it is decided, so that a run which is
	// stopped keeps what it had decided. Names proven by one attempt serve the others, so with --add-symbols all are
	// gated together.
	chunk := max(in.jobs, 1)
	if in.symbols != nil {
		chunk = max(len(addresses), 1)
	}
	for from := 0; from < len(addresses); from += chunk {
		part := addresses[from:min(from+chunk, len(addresses))]
		// The kept source of each function that has a candidate, read once.
		kept := map[uint32]*attempt{}
		var asked []*attempt
		for _, address := range part {
			group := byAddress[address]
			asked = append(asked, group...)
			if _, err := os.Stat(group[0].listed); err != nil {
				continue
			}
			k := readAttempt(list, filepath.ToSlash(filepath.Clean(group[0].listed)))
			if k.ready() && k.fn.Address != address {
				k.problem = "its header names another function"
			}
			kept[address] = k
			if k.ready() && k.state == "OPEN" && !shared(list, k) {
				asked = append(asked, k)
			}
		}
		gateAttempts(context.Background(), cfg, asked, in.jobs, runner)
		if in.symbols != nil {
			l, err := newLearner(cfg.Target, in.symbols.table, in.symbols.libs, list, stderr)
			if err != nil {
				return nil, err
			}
			cfg.Symbols = learnAttempts(l, cfg, asked, learned, runner, stdout)
		}
		for _, address := range part {
			group := byAddress[address]
			want := comparedSize(group, kept[address])
			d := keepDecision{address: address, best: bestOf(group, want), kept: kept[address], group: group}
			d.verdict, d.replace = judgeKeep(list, d.kept, d.best, group, in.floor)
			if in.exact && d.replace && !d.best.matches() {
				d.verdict, d.replace = "STAYS "+group[0].listed+": only an exact match is kept from a rewrite that may change meaning", false
			}
			if left := notCompared(group, want); left != "" {
				d.verdict += "; " + left
			}
			line := fmt.Sprintf("0x%08x %s", address, d.verdict)
			switch {
			case in.dry:
			case !d.replace:
				stayed++
				_, _ = fmt.Fprintln(stdout, line)
			default:
				if err := writeKept(cfg, d.best, d.kept, in.note, runner); err != nil {
					failed++
					_, _ = fmt.Fprintf(stdout, "0x%08x FAILED %s: %s\n", address, d.best.listed, oneLine(err.Error()))
					break
				}
				d.written = true
				written++
				switch {
				case d.best.matches():
					same++
					for _, p := range learned[d.best] {
						added[p.name] = p
					}
				case d.kept != nil:
					nearer++
				default:
					first++
				}
				_, _ = fmt.Fprintln(stdout, line)
			}
			decisions = append(decisions, d)
		}
	}
	if in.dry {
		return decisions, nil
	}
	// An entry is written down only for a source that was kept and passed the gate again.
	if in.symbols != nil {
		if err := writeSymbols(in.symbols.file, added, stdout); err != nil {
			return nil, err
		}
	}
	if !in.quiet {
		_, _ = fmt.Fprintf(stdout, "%d functions: %d written (%d SAME, %d nearer, %d first attempts), %d stay, %d failed, %d sources unread\n",
			len(addresses), written, same, nearer, first, stayed, failed, len(problems))
	}
	return decisions, nil
}

// learnAttempts gates again, one at a time, every attempt that differs, with the names that can be proven. It records
// the proofs each attempt used and returns the symbols with all of them.
func learnAttempts(l *learner, cfg gate.Config, asked []*attempt, learned map[*attempt][]proof, runner gate.Runner,
	stdout io.Writer) map[string]uint32 {
	symbols := maps.Clone(cfg.Symbols)
	if symbols == nil {
		symbols = map[string]uint32{}
	}
	for _, a := range asked {
		if a.res.Err != nil || a.res.Verdict.Same || a.res.Verdict.Moved {
			continue
		}
		one := cfg
		one.Function = a.fn
		v, with, used, notes, err := l.check(one, runner)
		for _, note := range notes {
			_, _ = fmt.Fprintf(stdout, "%s: %s\n", a.path, note)
		}
		// A verdict that still differs was measured with a name that is not going to be written, so score and regress
		// would not reproduce it: the attempt keeps what the map as it is says.
		if err != nil || len(used) == 0 || !v.Same || v.Masked != 0 {
			continue
		}
		a.res.Verdict, learned[a] = v, used
		for _, p := range used {
			symbols[p.name] = with[p.name]
		}
	}
	return symbols
}

// noteToken finds the words the gate reads from a source's header block.
var noteToken = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?:flags|size|behind)=`)

// checkNote refuses a note that would make the source it is written into one the gate refuses next time: a second line,
// or a flags=, size= or behind= that the gate would read as a declaration of its own.
func checkNote(note string) error {
	if strings.ContainsAny(note, "\r\n") {
		return errors.New("--note must be one line")
	}
	if noteToken.MatchString(note) {
		return errors.New("--note may not hold flags=, size= or behind=: the gate reads those from the header")
	}
	return nil
}

// shared reports whether a source holds more than one function: the list gives its file to another entry, or the file has
// another header. keep rewrites a whole file, so it never takes such a file.
func shared(list []gate.Function, a *attempt) bool {
	_, total, _ := gate.HeaderOrdinal(a.text, a.fn.Address)
	if total > 1 {
		return true
	}
	n := 0
	for _, fn := range list {
		if sameFile(fn.Source, a.listed) {
			n++
		}
	}
	return n > 1
}

// comparedSize is the size, in bytes, that sources are measured over when they are compared by DISTANCE. An open
// function takes its size from each source's own header, so two sources may be measured over different stretches of
// the target, and the shorter stretch is the easier one. The kept source sets the size; with none kept, the largest
// size that any candidate declares and the gate could measure does.
func comparedSize(group []*attempt, kept *attempt) int {
	if kept != nil {
		return kept.size()
	}
	most := 0
	for _, a := range group {
		if a.distance() != nil {
			most = max(most, a.size())
		}
	}
	return most
}

// notCompared says which candidates were left out of the comparison because they declare another size than want, or "".
func notCompared(group []*attempt, want int) string {
	var left []string
	for _, a := range group {
		if a.distance() != nil && want > 0 && a.size() != want {
			left = append(left, fmt.Sprintf("%s declares size %d", a.path, a.size()))
		}
	}
	if len(left) == 0 {
		return ""
	}
	return fmt.Sprintf("not compared, as sources are compared over one size (%d): %s", want, strings.Join(left, ", "))
}

// bestOf is the candidate of a function that matches, else the one that measures nearest over the size want, else nil.
// A match is the gate's own answer at its own size and is taken whatever size it declares. Candidates that tie stay in
// the order of their paths, so the first of them wins.
func bestOf(group []*attempt, want int) *attempt {
	var best *attempt
	for _, a := range group {
		switch {
		case a.matches():
			return a
		case a.distance() == nil || a.size() != want:
		case best == nil || a.distance().Nearer(*best.distance()):
			best = a
		}
	}
	return best
}

// judgeKeep says what keep does with a function's best candidate, and whether it writes it. kept is nil when nothing is
// kept yet. best is nil when no candidate matches or could be measured. floor is the percent of the target's bytes a first
// attempt needs right, leastFloor or more.
func judgeKeep(list []gate.Function, kept, best *attempt, group []*attempt, floor int) (string, bool) {
	where := group[0].listed
	stays := func(why string) (string, bool) { return "STAYS " + where + ": " + why, false }
	switch {
	case kept != nil && !kept.ready():
		return stays("the kept source has no function header this command can read, so it is left as it is")
	case kept != nil && kept.state == "MATCH":
		return stays("the kept source is headed MATCH, and a MATCH is never replaced")
	case kept != nil && shared(list, kept):
		return stays("the kept source holds more than one function, and keep rewrites a whole file")
	case kept != nil && kept.matches():
		return stays("the kept source already matches (its header still says OPEN)")
	case kept != nil && kept.res.Err != nil:
		return stays("the kept source cannot be measured (" + kept.says() + "), so it is left for a person to read")
	case best != nil && shared(list, best):
		return stays(best.path + " holds more than one function, and keep rewrites a whole file")
	case best != nil && best.matches():
		return "KEPT match " + where + " <- " + best.path + ": SAME", true
	case kept != nil && kept.distance() == nil:
		return stays("the kept source gave no distance, so a candidate cannot be compared with it: " + kept.says())
	case best == nil:
		return stays("no candidate matches or could be measured: " + group[0].path + " " + group[0].says())
	}
	d := *best.distance()
	switch {
	case kept == nil:
		// The compiled length is known only to within d.Size, so only what is left after it counts as right. An open
		// function's target is the gap to the next function, so a short stub cannot pass for a part of itself.
		if (best.size()-d.Size-d.Bytes)*100 < best.extent()*floor {
			need := "a tenth"
			if floor != leastFloor {
				need = fmt.Sprintf("%d percent", floor)
			}
			return stays("a first attempt needs " + need + " of the target's bytes right: DISTANCE " + d.String())
		}
		return "KEPT first attempt " + where + " <- " + best.path + ": DISTANCE " + d.String(), true
	case d.Nearer(*kept.distance()):
		return fmt.Sprintf("KEPT nearer %s <- %s: DISTANCE %s (was DISTANCE %s)", where, best.path, d, kept.distance()), true
	}
	return stays(fmt.Sprintf("%s is not nearer: DISTANCE %s (kept DISTANCE %s)", best.path, d, kept.distance()))
}

// writeKept writes the candidate over the kept source, its header made to say what the gate said. A MATCH header is
// written only for a candidate the gate said SAME for, and the file written is gated again: when it does not say SAME,
// what was there before is put back.
func writeKept(cfg gate.Config, best, kept *attempt, note string, runner gate.Runner) error {
	oldNote := ""
	if kept != nil {
		oldNote = openNote(string(kept.text))
	}
	text := keptText(string(best.text), best.matches(), best.distance(), firstOf(note, oldNote, openNote(string(best.text))))
	var prior []byte
	if kept != nil {
		prior = kept.text
	}
	// A guessed name belongs to the function, so a rewrite takes it over from the source it replaces.
	text, err := carryName(text, string(prior), best.fn.Address)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(best.listed), 0o755); err != nil { //nolint:gosec // G301: a source folder
		return err
	}
	if err := os.WriteFile(best.listed, []byte(text), 0o644); err != nil { //nolint:gosec // G306: a source
		return err
	}
	if !best.matches() {
		return nil
	}
	again := best.fn
	again.Source = best.listed
	again.Symbol = symbolOf(text, again.Address, again.Symbol)
	cfg.Function = again
	v, err := gate.Check(context.Background(), cfg, runner)
	if err == nil && v.Same && v.Masked == 0 {
		return nil
	}
	if kept != nil {
		_ = os.WriteFile(best.listed, prior, 0o644) //nolint:gosec // G306: a source
	} else {
		_ = os.Remove(best.listed)
	}
	if err != nil {
		return fmt.Errorf("the file written does not pass the gate again, and was taken back: %w", err)
	}
	return errors.New("the file written does not pass the gate again, and was taken back")
}

// carryName gives text the guessed name that old has for the function at va, unless text names the function itself.
func carryName(text, old string, va uint32) (string, error) {
	name, ok, err := headers.NameOf(old, va)
	if err != nil || !ok {
		return text, nil // a source whose marker cannot be read has no name to hand on
	}
	if _, own, err := headers.NameOf(text, va); err == nil && own {
		return text, nil
	}
	out, err := headers.Rename(text, name)
	if err != nil {
		return "", fmt.Errorf("the kept source's guessed name %s cannot be carried to the rewrite: %w", name.Name, err)
	}
	return out, nil
}

// firstOf is the first of its arguments that is not empty.
func firstOf(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}

// openNote is the text of the "// OPEN:" line in the header block of a source, or "".
func openNote(text string) string {
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line != "" && !strings.HasPrefix(line, "//") {
			return ""
		}
		if note, ok := strings.CutPrefix(line, "// OPEN:"); ok {
			return strings.TrimSpace(note)
		}
	}
	return ""
}

// keptText is the candidate with its header made to say what the gate said: the state word MATCH when matched is true
// and OPEN otherwise, and for an open source an "// OPEN:" line and the "// DISTANCE" line of the measurement. The OPEN and
// DISTANCE lines the candidate had are replaced, and nothing else changes.
func keptText(text string, matched bool, d *gate.Distance, note string) string {
	eol := "\n"
	if strings.Contains(text, "\r\n") {
		eol = "\r\n"
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	first := 0
	for first < len(lines) && strings.TrimSpace(lines[first]) == "" {
		first++
	}
	if first == len(lines) {
		return text
	}
	state := "OPEN"
	if matched {
		state = "MATCH"
	}
	head := stateWord.ReplaceAllString(strings.TrimSpace(lines[first]), "${1}"+state)
	out := append(append([]string{}, lines[:first]...), head)
	if state == "OPEN" {
		if note == "" {
			note = "does not match yet."
		}
		out = append(out, "// OPEN: "+note)
		if d != nil {
			out = append(out, "// DISTANCE "+d.String())
		}
	}
	inBlock := true
	for _, l := range lines[first+1:] {
		inBlock = inBlock && strings.HasPrefix(strings.TrimSpace(l), "//")
		trimmed := strings.TrimSpace(l)
		if inBlock && (strings.HasPrefix(trimmed, "// OPEN:") || strings.HasPrefix(trimmed, "// DISTANCE ")) {
			continue
		}
		out = append(out, l)
	}
	return strings.Join(out, eol)
}
