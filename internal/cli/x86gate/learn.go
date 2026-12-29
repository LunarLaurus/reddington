package x86gate

import (
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/pe"
)

// This file is --add-symbols. A source whose every byte is right can still differ only because the symbol map lacks a
// name. The address the target's reference implies says which name to look up and nothing more: an entry is added only
// when the address of that name is proven without the source being checked, and the two agree. The proofs are:
//
//   - a library given with --lib places a function of that name at exactly one function start of the program;
//   - another source of the list defines it, and that source is SAME with nothing masked at its listed address.
//
// Names of the program's import table need no entry, as the gate resolves them itself.

// learner proves addresses for names. It is used by one goroutine at a time.
type learner struct {
	list []gate.Function
	// library holds, for a name the libraries place, every address they place it at.
	library map[string][]uint32
	// found are the proofs looked for so far; a nil entry is a name with none.
	found map[string]*proof
}

// proof is an address for a name and where it comes from.
type proof struct {
	name    string
	address uint32
	from    string
}

// newLearner reads the libraries and places their functions among the program's function starts, those of the table and
// of the list.
func newLearner(target, table string, libs []string, list []gate.Function, stderr io.Writer) (*learner, error) {
	l := &learner{list: list, library: map[string][]uint32{}, found: map[string]*proof{}}
	if len(libs) == 0 {
		return l, nil
	}
	raw, err := os.ReadFile(target) //nolint:gosec // G304: the target the caller names
	if err != nil {
		return nil, err
	}
	img, err := pe.Parse(raw)
	if err != nil {
		return nil, fmt.Errorf("--lib with --add-symbols needs a 32-bit program: %w", err)
	}
	starts, err := readStarts(table)
	if err != nil {
		return nil, err
	}
	for _, fn := range list {
		starts = append(starts, fn.Address)
	}
	slices.Sort(starts)
	starts = slices.Compact(starts)
	var cands []libmatch.Candidate
	skipped := map[string]int{}
	for _, path := range libs {
		got, err := libraryCandidates(path, skipped)
		if err != nil {
			return nil, err
		}
		cands = append(cands, got...)
	}
	for reason, n := range skipped {
		_, _ = fmt.Fprintf(stderr, "add-symbols: skipped %d library members: %s\n", n, reason)
	}
	longest := 0
	size := map[string]int{}
	for _, c := range cands {
		longest = max(longest, c.Size())
		size[c.Name] = max(size[c.Name], c.Size())
	}
	for _, r := range libmatch.Match(starts, windowOf(img, longest), cands).Rows {
		// A very short function fits many places by chance, so a place it fits proves nothing.
		if size[r.Name] >= libmatch.MinBytes {
			l.library[r.Name] = append(l.library[r.Name], r.Address)
		}
	}
	return l, nil
}

// prove is the proven address of name, or nil. notAt is the address of the function being checked: its own sources prove
// nothing about it.
func (l *learner) prove(cfg gate.Config, name string, notAt uint32, runner gate.Runner) *proof {
	if at := l.library[name]; len(at) > 0 {
		if len(at) != 1 {
			return nil // the libraries put the name at two places
		}
		return &proof{name, at[0], "a library places it at one function start"}
	}
	if p, ok := l.found[name]; ok && (p == nil || p.address != notAt) {
		return p
	}
	p := l.fromSources(cfg, name, notAt, runner)
	l.found[name] = p
	return p
}

// fromSources looks for a source of the list that defines name and is SAME at its listed address.
func (l *learner) fromSources(cfg gate.Config, name string, notAt uint32, runner gate.Runner) *proof {
	word := identifierOf(name)
	cfg.Suggestions = nil
	var hit *proof
	for _, fn := range l.list {
		if fn.Address == notAt || fn.Symbol != "" && fn.Symbol != name {
			continue
		}
		if fn.Symbol == "" {
			text, err := os.ReadFile(fn.Source) //nolint:gosec // G304: a source the list names
			if err != nil || word == "" || !strings.Contains(string(text), word) {
				continue
			}
		}
		cfg.Function = fn
		// The compile that says which name the source defines comes first: only the definer is worth gating.
		if defined, err := gate.Parent(context.Background(), cfg, runner); err != nil || defined != name {
			continue
		}
		v, err := gate.Check(context.Background(), cfg, runner)
		if err != nil || !v.Same || v.Masked != 0 {
			continue
		}
		if hit != nil && hit.address != fn.Address {
			return nil // two sources at two addresses define the name
		}
		hit = &proof{name, fn.Address, filepath.ToSlash(fn.Source) + " is SAME and defines it"}
	}
	return hit
}

// identifierOf is the plain identifier inside a decorated name, or "" for one that spells none, such as a constructor.
func identifierOf(name string) string {
	switch {
	case strings.HasPrefix(name, "??"):
		return ""
	case strings.HasPrefix(name, "?"), strings.HasPrefix(name, "@"):
		name = name[1:]
	default:
		name = strings.TrimPrefix(name, "_")
	}
	word, _, _ := strings.Cut(name, "@")
	return word
}

// check gates the function of cfg, adding to its symbols the names the source refers to that have a proven address equal
// to the one the target implies. It returns the last verdict, the symbols it was reached with, the proofs used and what
// stays unproven. The caller writes a proof down only for a source that is SAME with nothing masked.
func (l *learner) check(cfg gate.Config, runner gate.Runner) (gate.Verdict, map[string]uint32, []proof, []string, error) {
	symbols := maps.Clone(cfg.Symbols)
	if symbols == nil {
		symbols = map[string]uint32{}
	}
	var used []proof
	for {
		cfg.Symbols, cfg.Suggestions = symbols, &gate.Suggestions{}
		v, err := gate.Check(context.Background(), cfg, runner)
		if err != nil || v.Same {
			return v, symbols, used, nil, err
		}
		var notes []string
		added := false
		cfg.Suggestions.Each(func(name string, implied uint32) {
			if _, held := symbols[name]; held || strings.HasPrefix(name, "_$E") {
				return
			}
			switch p := l.prove(cfg, name, cfg.Function.Address, runner); {
			case p == nil:
				notes = append(notes, fmt.Sprintf("SUGGEST %s 0x%08x (not proven, not added)", name, implied))
			case p.address != implied:
				notes = append(notes, fmt.Sprintf("%s is at 0x%08x (%s) and the source refers to 0x%08x", name, p.address, p.from,
					implied))
			default:
				symbols[name], added = p.address, true
				used = append(used, *p)
			}
		})
		if !added {
			return v, symbols, used, notes, nil
		}
	}
}

// checkSymbolFile refuses a symbol map that entries cannot be added to.
func checkSymbolFile(path, pinned string) error {
	switch {
	case path == "":
		return errors.New("--add-symbols needs --symbols")
	case pinned != "":
		return errors.New("--add-symbols writes the symbol file, so it cannot be pinned with --symbols-sha256")
	case strings.EqualFold(filepath.Ext(path), ".sym"):
		return errors.New("--add-symbols does not write a .SYM file")
	}
	return nil
}

// writeSymbols appends the proofs to the symbol map, each with its proof in a comment, and prints an ADDED line for each.
func writeSymbols(path string, proofs map[string]proof, stdout io.Writer) error {
	if len(proofs) == 0 {
		return nil
	}
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the symbol file the caller names
	if err != nil {
		return err
	}
	names := make([]string, 0, len(proofs))
	for name := range proofs {
		names = append(names, name)
	}
	sort.Strings(names)
	var b strings.Builder
	b.WriteString(strings.TrimRight(string(raw), "\r\n") + "\n")
	for _, name := range names {
		p := proofs[name]
		fmt.Fprintf(&b, "\n# proof: %s\n[[symbol]]\nname = %q\naddress = \"0x%08x\"\n", p.from, p.name, p.address)
		_, _ = fmt.Fprintf(stdout, "ADDED %s 0x%08x: %s\n", p.name, p.address, p.from)
	}
	if _, err := gate.ParseSymbols([]byte(b.String())); err != nil {
		return fmt.Errorf("the entries would make a symbol map that does not load: %w", err)
	}
	return os.WriteFile(path, []byte(b.String()), 0o644) //nolint:gosec // G306: a project file
}
