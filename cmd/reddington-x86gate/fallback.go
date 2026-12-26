package main

import (
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/permute"
)

// otherSpellings are what else a near miss is tried as: the endings the compiler's habits give it, and the line rewrites
// of the permute generator, which the search's own rewrites do not all cover.
func otherSpellings(compiler, text string) []string {
	out := lift.DialectFor(compiler).Endings(text)
	all, err := permute.NewPermute(map[string][]byte{"draft.c": []byte(text)}).Generate("", 0, 1)
	if err != nil {
		return out
	}
	for _, c := range all {
		if data := c.Files["draft.c"]; permute.ContainsForbidden(data) == "" {
			out = append(out, string(data))
		}
	}
	return out
}

// sweep looks for a way to make the nearest source equal that the search does not take: another spelling under the
// function's own switches, then the same source and its spellings under each of the other switch sets. It returns the
// function with the switches that did it.
func sweep(compiler, text string, fn gate.Function, sets []string, batch int,
	compile func(gate.Function, []string) ([]permute.Compiled, error)) (string, gate.Function, bool, error) {
	spellings := otherSpellings(compiler, text)
	for i, set := range append([]string{fn.Flags}, sets...) {
		if i > 0 && set == fn.Flags {
			continue
		}
		at := fn
		at.Flags = set
		texts := spellings
		if i > 0 {
			texts = append([]string{text}, lift.DialectFor(compiler).Endings(text)...)
		}
		for from := 0; from < len(texts); from += batch {
			part := texts[from:min(from+batch, len(texts))]
			done, err := compile(at, part)
			if err != nil {
				return "", fn, false, err
			}
			for _, d := range done {
				if d.Equal() {
					return part[d.Index], at, true, nil
				}
			}
		}
	}
	return "", fn, false, nil
}
