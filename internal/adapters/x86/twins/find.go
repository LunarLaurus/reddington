package twins

import (
	"fmt"
	"sort"
)

// Known is a matched function: where it is, how long, and the source that matches it.
type Known struct {
	Address uint32
	Size    int
	Source  string
	// Read and Contains are set for a function of another program: they read that program's bytes and say whether an
	// address is inside it. Nil means the function is the target's own.
	Read     Reader
	Contains func(uint32) bool
}

// Target is a function to find a twin for.
type Target struct {
	Address uint32
	Size    int
}

// Proposal pairs a target with the matched function whose code it equals.
type Proposal struct {
	// To is the target's address and Size its size.
	To   uint32
	Size int
	// From is the matched function the candidate is made from: the one at the lowest address among the twins.
	From Known
	// Pairs maps each address From refers to to the target's address at the same place.
	Pairs map[uint32]uint32
	// Others are the addresses of the other matched twins, which would give the same candidate bytes.
	Others []uint32
	// Matches are all the matched twins in address order, From first, each with its own pairs, so a caller can take the
	// next one when a source cannot be rewritten.
	Matches []Match
}

// Match is one matched twin of a target and the pairs that map its addresses to the target's.
type Match struct {
	Known Known
	Pairs map[uint32]uint32
}

// Reader returns n bytes of the target at the virtual address va.
type Reader func(va uint32, n int) ([]byte, error)

type masked struct {
	known Known
	refs  []Ref
}

// Find proposes a twin for every target whose masked code equals a matched function's of the same size. Functions that
// do not decode take no part. The proposals are sorted by target address; a target is never proposed from itself.
func Find(known []Known, targets []Target, read Reader, inImage func(uint32) bool) ([]Proposal, error) {
	byShape := map[string][]masked{}
	for _, k := range known {
		readKnown, contains := read, inImage
		if k.Read != nil {
			readKnown, contains = k.Read, k.Contains
		}
		code, err := readKnown(k.Address, k.Size)
		if err != nil {
			return nil, fmt.Errorf("read 0x%08x: %w", k.Address, err)
		}
		shape, refs, ok := Mask(code, k.Address, contains)
		if !ok {
			continue
		}
		key := string(shape)
		byShape[key] = append(byShape[key], masked{known: k, refs: refs})
	}
	for key := range byShape {
		list := byShape[key]
		sort.Slice(list, func(i, j int) bool { return list[i].known.Address < list[j].known.Address })
	}
	var out []Proposal
	for _, tg := range targets {
		code, err := read(tg.Address, tg.Size)
		if err != nil {
			return nil, fmt.Errorf("read 0x%08x: %w", tg.Address, err)
		}
		shape, refs, ok := Mask(code, tg.Address, inImage)
		if !ok {
			continue
		}
		var matches []Match
		var others []uint32
		for _, m := range byShape[string(shape)] {
			if m.known.Read == nil && m.known.Address == tg.Address {
				continue
			}
			p, consistent := Pairs(m.refs, refs)
			if !consistent {
				continue
			}
			if len(matches) > 0 {
				others = append(others, m.known.Address)
			}
			matches = append(matches, Match{Known: m.known, Pairs: p})
		}
		if len(matches) == 0 {
			continue
		}
		out = append(out, Proposal{To: tg.Address, Size: tg.Size, From: matches[0].Known, Pairs: matches[0].Pairs,
			Others: others, Matches: matches})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].To < out[j].To })
	return out, nil
}
