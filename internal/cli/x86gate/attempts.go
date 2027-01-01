package x86gate

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/gate"
)

// This file is what keep, score and diff share: reading a source whose first line names the function it describes, and
// gating it. The function comes from the function list, by the address on that line, so the compared extent, the symbol
// and the gap to the next function are the list's and never the source's own claim. The source's header gives the state
// (MATCH or OPEN), the switches (flags=) and the size (size=), as for every other command.

// sourceExts are the extensions of the sources read from a folder.
var sourceExts = map[string]bool{".c": true, ".cc": true, ".cpp": true, ".cxx": true}

// sourcesOf expands the arguments: a file stands for itself and a folder for its sources, sorted, without its
// subfolders. A path is kept as it was written, so the gate reads the source where the person said it was.
func sourcesOf(args []string) ([]string, error) {
	var out []string
	for _, arg := range args {
		info, err := os.Stat(arg)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			out = append(out, filepath.ToSlash(filepath.Clean(arg)))
			continue
		}
		entries, err := os.ReadDir(arg)
		if err != nil {
			return nil, err
		}
		for _, e := range entries {
			if !e.IsDir() && sourceExts[strings.ToLower(filepath.Ext(e.Name()))] {
				out = append(out, filepath.ToSlash(filepath.Join(arg, e.Name())))
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

// attempt is one source and what the gate said of it.
type attempt struct {
	// path is the source, as the gate reads it.
	path string
	// text is the source's text when it was read.
	text []byte
	// state is the first header line's state word, MATCH or OPEN.
	state string
	// fn is the list entry the header's address names, with this source as its source.
	fn gate.Function
	// listed is the source the list gives that entry: where the best attempt at the function is kept.
	listed string
	// problem is why the source was not gated: its first line is no function header, or the list has no such function.
	problem string
	// res is the gate's answer, set by gateAttempts.
	res gate.Result
}

// readAttempt reads a source and binds it to its entry of the list.
func readAttempt(list []gate.Function, path string) *attempt {
	a := &attempt{path: path}
	text, err := os.ReadFile(path) //nolint:gosec // G304: a source the person names
	if err != nil {
		a.problem = err.Error()
		return a
	}
	a.text = text
	address, state, ok := gate.FirstHeader(text)
	if !ok {
		a.problem = "the first line is not a function header (// 0xADDRESS OPEN or MATCH ...)"
		return a
	}
	a.state = state
	for _, fn := range list {
		if fn.Address == address {
			a.listed = fn.Source
			fn.Source = path
			fn.Symbol = symbolOf(string(text), address, fn.Symbol)
			a.fn = fn
			return a
		}
	}
	a.problem = fmt.Sprintf("the function list has no function at the address of its header, 0x%08x", address)
	return a
}

// ready reports whether the gate can be asked about the attempt.
func (a *attempt) ready() bool { return a.problem == "" }

// size is the length the function has: the list's, or for an open function the size= its header declares. It is 0 when
// neither gives one.
func (a *attempt) size() int {
	if a.fn.Size > 0 {
		return a.fn.Size
	}
	size, _, _ := gate.HeaderSize(a.text)
	return size
}

// extent is the stretch of the target the function may cover: the gap to the next function for an open function, else
// its size.
func (a *attempt) extent() int {
	if a.fn.Gap > 0 {
		return a.fn.Gap
	}
	return a.size()
}

// matches reports whether the gate said SAME with nothing masked: the only answer that earns a MATCH header.
func (a *attempt) matches() bool {
	return a.ready() && a.res.Err == nil && a.res.Verdict.Same && a.res.Verdict.Masked == 0
}

// distance is the gate's DISTANCE when it measured a source that does not match, and nil when it did not.
func (a *attempt) distance() *gate.Distance {
	if !a.ready() || a.res.Err != nil || a.res.Verdict.Same {
		return nil
	}
	return a.res.Verdict.Distance
}

// says is the gate's answer as one line of text: the verdict word, the detail and, for a source that does not match, its
// DISTANCE.
func (a *attempt) says() string {
	if !a.ready() {
		return "ERROR " + oneLine(a.problem)
	}
	return verdictWord[classify(a.res)] + " " + rowDetail(a.res)
}

// gateAttempts asks the gate about every attempt that can be asked, at most jobs at once, each source where it is.
func gateAttempts(ctx context.Context, cfg gate.Config, attempts []*attempt, jobs int, runner gate.Runner) {
	var fns []gate.Function
	var asked []*attempt
	for _, a := range attempts {
		if a.ready() {
			fns = append(fns, a.fn)
			asked = append(asked, a)
		}
	}
	for i, r := range gate.RunAll(ctx, cfg, fns, jobs, runner) {
		asked[i].res = r
	}
}

// loadForSources reads what every one of these commands needs: the shared settings, the function list, the switch
// override file (which, as for a single function, outranks the switches of a header) and the switches of the header.
func (c *common) loadForSources(stderr io.Writer, flagsFile string) (gate.Config, []gate.Function, error) {
	*c.fromHeader = true
	cfg, list, err := c.load(stderr)
	if err != nil {
		return gate.Config{}, nil, err
	}
	if raw, err := os.ReadFile(flagsFile); err == nil { //nolint:gosec // G304: the switch override file the person names
		text := strings.TrimSpace(string(raw))
		cfg.Flags = &text
	} else if !os.IsNotExist(err) {
		return gate.Config{}, nil, fmt.Errorf("read switch override: %w", err)
	}
	return cfg, list, nil
}
