package x86gate

import (
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/adapters/x86/gate"
)

// expectedMovedFile is the --expect-moved file: the functions of the list whose SAME-MOVED verdict a regress run accepts.
//
//	[[moved]]
//	name = "c2_00401000"
//	address = "0x00401000"
type expectedMovedFile struct {
	Moved []struct {
		Name    string `toml:"name"`
		Address string `toml:"address"`
	} `toml:"moved"`
}

// loadExpectedMoved reads the --expect-moved file and returns the addresses it lists. Each entry must name a function of
// the list at the same address, and none may appear twice: a stale or mistyped entry is an error, never silently ignored.
func loadExpectedMoved(path string, list []gate.Function) (map[uint32]bool, error) {
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the operator names the file to read
	if err != nil {
		return nil, fmt.Errorf("--expect-moved: %w", err)
	}
	var f expectedMovedFile
	dec := toml.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		return nil, fmt.Errorf("--expect-moved: parse %s: %w", path, err)
	}
	byName := make(map[string]uint32, len(list))
	for _, fn := range list {
		byName[fn.Name] = fn.Address
	}
	out := make(map[uint32]bool, len(f.Moved))
	for i, e := range f.Moved {
		addr, err := strconv.ParseUint(e.Address, 0, 32)
		if err != nil {
			return nil, fmt.Errorf("--expect-moved: entry %d (%q): address %q: %w", i+1, e.Name, e.Address, err)
		}
		at, ok := byName[e.Name]
		switch {
		case !ok:
			return nil, fmt.Errorf("--expect-moved: entry %d names %q, which the function list does not hold", i+1, e.Name)
		case uint64(at) != addr:
			return nil, fmt.Errorf("--expect-moved: entry %d puts %q at %s, the function list at 0x%08x", i+1, e.Name, e.Address, at)
		case out[at]:
			return nil, fmt.Errorf("--expect-moved: entry %d lists %q a second time", i+1, e.Name)
		}
		out[at] = true
	}
	return out, nil
}
