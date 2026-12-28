package gate

import (
	"maps"
	"strings"
)

// scopedSymbols applies the entries of a symbol map that belong to one source file. An entry named "source|symbol"
// holds only while the function under test has that source, and wins there over the plain entry. Visual C++ numbers the
// routines it writes for static initialisers (_$E1, _$E2) afresh in every file, so one name stands for a different
// address in each.
func scopedSymbols(syms map[string]uint32, source string) map[string]uint32 {
	if source == "" {
		return syms
	}
	var out map[string]uint32
	for name, address := range syms {
		symbol, ok := strings.CutPrefix(name, source+"|")
		if !ok || symbol == "" {
			continue
		}
		if out == nil {
			out = maps.Clone(syms)
		}
		out[symbol] = address
	}
	if out == nil {
		return syms
	}
	return out
}
