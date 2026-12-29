// Package seedgen runs the x86 readers that write first candidates from a function's instructions alone: the seed reader
// (field getters, setters, stores, constants), the wrapper reader (one call), the constructor and destructor readers and
// the reader of start-up functions. The seeds and
// rounds commands and the worker's seeds generator all take their candidates from here, so they always agree.
package seedgen

import (
	"sort"

	"reddington/internal/adapters/x86/ctors"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/seeds"
	"reddington/internal/adapters/x86/wrappers"
)

// Candidate is one candidate of any reader: the form and switch set it names, and its source.
type Candidate struct {
	Form, Flags string
	Render      func(address uint32, size int) string
	// Symbols are names the candidate's object uses that no address spells, with the addresses the target gives them
	// (a class's constructor). A driver adds them to the symbol map for this candidate. Nil for most readers.
	Symbols map[string]uint32
	// Extra are more functions the source holds, each with its own header line (the exit function of a start-up
	// function). A driver keeps the source only when every one of them is the target's too. Nil for most readers.
	Extra []ctors.Header
	// Symbol is the name the function has in the object when the source cannot say it, such as a destructor the compiler
	// writes. Empty for most candidates.
	Symbol string
}

// For reads code, the whole function at va in img, with the seed reader, then the wrapper reader, then the constructor
// reader (then the readers of destructors, start-up functions and new-expressions), and returns the kind and the candidates in order under the given switch sets. When all refuse it, ok is false
// and the kind is the wrapper reader's reason instead.
func For(code []byte, va uint32, img *pe.Image, sets []string) (kind string, cands []Candidate, ok bool) {
	return read(code, va, img, sets)
}

// ForLifted is For with the lifter's candidates of the whole function after the reader's, or alone under the kind "lift"
// when every reader refuses.
func ForLifted(code []byte, va uint32, img *pe.Image, sets []string, dialect lift.Dialect) (kind string, cands []Candidate, ok bool) {
	kind, cands, ok = For(code, va, img, sets)
	lifted := liftCandidates(code, va, img, sets, dialect)
	switch {
	case len(lifted) == 0:
		return kind, cands, ok
	case !ok:
		return liftKind, lifted, true
	}
	return kind, append(cands, lifted...), true
}

// read is For without the lifter.
func read(code []byte, va uint32, img *pe.Image, sets []string) (kind string, cands []Candidate, ok bool) {
	if facts, ok := seeds.Read(code); ok {
		var out []Candidate
		for _, c := range seeds.Candidates(facts, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render})
		}
		return string(facts.Kind), out, true
	}
	where := func(a uint32) wrappers.Where {
		switch _, inData := img.DataExtent(a, 1); {
		case inData:
			return wrappers.InData
		case img.Contains(a):
			return wrappers.InCode
		}
		return wrappers.Outside
	}
	if call, ok := wrappers.Read(code, va, where); ok {
		var out []Candidate
		for _, c := range wrappers.Candidates(call, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render})
		}
		return "call", out, true
	}
	if ctor, why := ctors.Read(code, va, where); why == "" {
		var out []Candidate
		for _, c := range ctors.Candidates(ctor, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render})
		}
		return "ctor", out, true
	}
	if counter, why := ctors.ReadCounted(code); why == "" {
		var out []Candidate
		for _, c := range ctors.CountedCandidates(counter, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render})
		}
		return "ctor", out, true
	}
	if d, why := ctors.ReadDeleting(code, va); why == "" {
		var out []Candidate
		for _, c := range ctors.DeletingCandidates(d, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render})
		}
		return "dtor", out, true
	}
	if d, why := ctors.ReadPlainDtor(code, va); why == "" {
		var out []Candidate
		for _, c := range ctors.PlainDtorCandidates(d, va, sets) {
			symbol := ""
			if !d.Written {
				symbol = c.Symbol()
			}
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render, Symbols: c.Symbols(), Symbol: symbol})
		}
		return "dtor", out, true
	}
	if d, why := ctors.ReadBorlandDeleting(code, va); why == "" {
		var out []Candidate
		for _, c := range ctors.BorlandDeletingCandidates(d, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render})
		}
		return "dtor", out, true
	}
	if s, why := ctors.ReadStartup(code, va, img); why == "" {
		var out []Candidate
		for _, c := range ctors.StartupCandidates(s, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render, Symbols: c.Symbols, Extra: c.Extra})
		}
		return "startup", out, true
	}
	if f, why := ctors.ReadFactory(code, va, img); why == "" {
		var out []Candidate
		for _, c := range ctors.FactoryCandidates(f, sets) {
			out = append(out, Candidate{Form: c.Form, Flags: c.Flags, Render: c.Render, Symbols: c.Symbols})
		}
		return "new", out, true
	}
	return wrappers.Why(code, va, where), nil, false
}

// CommonFlags returns the n switch sets the functions use most, most used first, ties in text order.
func CommonFlags(fns []gate.Function, n int) []string {
	count := map[string]int{}
	for _, f := range fns {
		count[f.Flags]++
	}
	sets := make([]string, 0, len(count))
	for s := range count {
		sets = append(sets, s)
	}
	sort.Slice(sets, func(i, j int) bool {
		if count[sets[i]] != count[sets[j]] {
			return count[sets[i]] > count[sets[j]]
		}
		return sets[i] < sets[j]
	})
	if len(sets) > n {
		sets = sets[:n]
	}
	return sets
}
