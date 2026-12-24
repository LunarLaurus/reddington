package landing

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/gate"
)

// DefaultSymbolsFile is the project's symbol map when the project names none.
const DefaultSymbolsFile = ".reddington/symbols.toml"

// checkSymbols refuses a batch whose symbols the project's map, as the base branch holds it, does not carry. A name the map
// holds at the batch's address needs nothing. A name the map lacks, or holds at another address, would need the map edited,
// which landing does not do; every such name is listed. A project without a map file holds no name.
func (l *lander) checkSymbols() error {
	if len(l.batch.Symbols) == 0 {
		return nil
	}
	rel := l.o.Project.SymbolsFile
	if rel == "" {
		rel = DefaultSymbolsFile
	}
	raw, err := os.ReadFile(filepath.Join(l.d.Repo.Dir, filepath.FromSlash(rel))) //nolint:gosec // G304: a file of the working copy
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("landing: %w", err)
	}
	var known map[string]uint32
	if err == nil {
		if known, err = gate.ParseSymbols(raw); err != nil {
			return fmt.Errorf("landing: %s on the base branch: %w", rel, err)
		}
	}
	return unmatchedSymbols(l.batch.Symbols, known, rel)
}

// unmatchedSymbols returns nil when every wanted name is in known at the same address, and otherwise an error that names
// each one that is missing or placed elsewhere.
func unmatchedSymbols(wanted, known map[string]uint32, file string) error {
	var problems []string
	for name, addr := range wanted {
		have, ok := known[name]
		switch {
		case !ok:
			problems = append(problems, fmt.Sprintf("%s (0x%08x) is not in the map", name, addr))
		case have != addr:
			problems = append(problems, fmt.Sprintf("%s is 0x%08x in the map and 0x%08x in the batch", name, have, addr))
		}
	}
	if len(problems) == 0 {
		return nil
	}
	sort.Strings(problems)
	return fmt.Errorf("landing: the batch needs symbols that %s does not hold; landing does not edit the map, so land those with it first: %s",
		file, strings.Join(problems, "; "))
}
