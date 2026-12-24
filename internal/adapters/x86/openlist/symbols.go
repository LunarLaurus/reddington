package openlist

import (
	"sort"

	"reddington/internal/adapters/x86/mapsym"
)

// StartsFromSymbols turns a 16-bit program's public symbols (its .SYM file) into starts: every symbol of a segment that
// holds code is the start of a function of the program's own. It also returns each start's name, by address; when two
// symbols share an address the first in file order is kept. The starts are sorted by address.
func StartsFromSymbols(syms []mapsym.Symbol, isCode func(segment uint16) bool) ([]Start, map[uint32]string) {
	names := map[uint32]string{}
	var starts []Start
	for _, s := range syms {
		if s.Segment == 0 || !isCode(s.Segment) {
			continue
		}
		a := uint32(s.Segment)<<16 | uint32(s.Offset)
		if _, dup := names[a]; dup {
			continue
		}
		names[a] = s.Name
		starts = append(starts, Start{Address: a, Program: true, Segmented: true})
	}
	sort.Slice(starts, func(i, j int) bool { return starts[i].Address < starts[j].Address })
	return starts, names
}
