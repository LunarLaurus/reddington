// Package similar finds, for a function still to match, the matched functions whose code is closest to it. Each
// function is decoded into one token per instruction, with every address masked as the twins generator masks it; two
// functions are compared by the exact edit distance of their token sequences and by the longest run of tokens they share.
// The closest matched function is the best example to start from: its source is C that this compiler turned into
// nearly this code. The result is a hint for a person or an agent, never a verdict.
package similar

import (
	"fmt"
	"sort"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/twins"
)

// Tokens decodes code, the bytes of the function at va, and returns one token per instruction: the instruction's bytes
// with every address masked. ok is false when the bytes do not decode.
func Tokens(code []byte, va uint32, inImage func(uint32) bool) ([]string, bool) {
	shape, _, ok := twins.Mask(code, va, inImage)
	if !ok {
		return nil, false
	}
	var toks []string
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return nil, false
		}
		toks = append(toks, string(shape[at:at+inst.Len]))
		at += inst.Len
	}
	return toks, true
}

// Distance is the edit distance between two token sequences: the fewest insertions, deletions and substitutions that
// turn one into the other.
func Distance(a, b []string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// LongestRun is the length of the longest stretch of tokens a and b share, and where it starts in a.
func LongestRun(a, b []string) (n, at int) {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			if a[i-1] == b[j-1] {
				cur[j] = prev[j-1] + 1
				if cur[j] > n {
					n, at = cur[j], i-cur[j]
				}
			} else {
				cur[j] = 0
			}
		}
		prev, cur = cur, prev
		clear(cur)
	}
	return n, at
}

// Func is a function by address and size.
type Func struct {
	Address uint32
	Size    int
}

// Neighbour is one matched function close to a target.
type Neighbour struct {
	Address uint32
	// Distance is the edit distance of the token sequences, Run the longest shared stretch, in instructions.
	Distance, Run int
	// Score is 1 - Distance / max(length), 1 for the same code.
	Score float64
}

// Result is a target and its closest matched functions, best first.
type Result struct {
	Address    uint32
	Size       int
	Length     int // instructions
	Neighbours []Neighbour
}

// Reader returns n bytes of the target at the virtual address va.
type Reader func(va uint32, n int) ([]byte, error)

type decoded struct {
	fn   Func
	toks []string
	bag  map[string]int
}

// shortlist is how many matched functions, closest by shared tokens, get the exact comparison per target.
const shortlist = 64

// Rank returns, for each target that decodes, up to keep matched functions closest to it, best score first and then by
// address; a target is never its own neighbour. Every matched function is first compared by the tokens it shares with the
// target, and the closest shortlist of them by the exact edit distance.
func Rank(targets, known []Func, read Reader, inImage func(uint32) bool, keep int) ([]Result, error) {
	var pool []decoded
	for _, k := range known {
		d, ok, err := decode(k, read, inImage)
		if err != nil {
			return nil, err
		}
		if ok {
			pool = append(pool, d)
		}
	}
	var decodedTargets []decoded
	for _, tg := range targets {
		d, ok, err := decode(tg, read, inImage)
		if err != nil {
			return nil, err
		}
		if ok {
			decodedTargets = append(decodedTargets, d)
		}
	}
	return closest(decodedTargets, pool, keep), nil
}

// Sequence is a function already decoded, one token per instruction.
type Sequence struct {
	Address uint32
	Tokens  []string
}

// Closest is Rank for functions the caller decodes, such as those of a 16-bit program.
func Closest(targets, known []Sequence, keep int) []Result {
	wrap := func(in []Sequence) []decoded {
		out := make([]decoded, len(in))
		for i, s := range in {
			bag := map[string]int{}
			for _, t := range s.Tokens {
				bag[t]++
			}
			out[i] = decoded{fn: Func{Address: s.Address}, toks: s.Tokens, bag: bag}
		}
		return out
	}
	return closest(wrap(targets), wrap(known), keep)
}

func closest(targets, pool []decoded, keep int) []Result {
	var out []Result
	for _, d := range targets {
		tg := d.fn
		type cand struct {
			p      *decoded
			shared int
		}
		cands := make([]cand, 0, len(pool))
		for i := range pool {
			if pool[i].fn.Address == tg.Address {
				continue
			}
			cands = append(cands, cand{&pool[i], sharedTokens(d.bag, pool[i].bag)})
		}
		sort.SliceStable(cands, func(i, j int) bool {
			if cands[i].shared != cands[j].shared {
				return cands[i].shared > cands[j].shared
			}
			return cands[i].p.fn.Address < cands[j].p.fn.Address
		})
		if len(cands) > shortlist {
			cands = cands[:shortlist]
		}
		ns := make([]Neighbour, 0, len(cands))
		for _, c := range cands {
			dist := Distance(d.toks, c.p.toks)
			run, _ := LongestRun(d.toks, c.p.toks)
			ns = append(ns, Neighbour{Address: c.p.fn.Address, Distance: dist, Run: run,
				Score: 1 - float64(dist)/float64(max(len(d.toks), len(c.p.toks)))})
		}
		sort.SliceStable(ns, func(i, j int) bool {
			if ns[i].Score != ns[j].Score {
				return ns[i].Score > ns[j].Score
			}
			return ns[i].Address < ns[j].Address
		})
		if len(ns) > keep {
			ns = ns[:keep]
		}
		out = append(out, Result{Address: tg.Address, Size: tg.Size, Length: len(d.toks), Neighbours: ns})
	}
	return out
}

func decode(f Func, read Reader, inImage func(uint32) bool) (decoded, bool, error) {
	code, err := read(f.Address, f.Size)
	if err != nil {
		return decoded{}, false, fmt.Errorf("read 0x%08x: %w", f.Address, err)
	}
	toks, ok := Tokens(code, f.Address, inImage)
	if !ok {
		return decoded{}, false, nil
	}
	bag := map[string]int{}
	for _, t := range toks {
		bag[t]++
	}
	return decoded{fn: f, toks: toks, bag: bag}, true, nil
}

// sharedTokens counts the tokens two multisets share.
func sharedTokens(a, b map[string]int) int {
	n := 0
	for t, ca := range a {
		n += min(ca, b[t])
	}
	return n
}

// Aligned returns the pairs of positions, one in a and one in b, that hold the same token in a shortest edit of a into
// b.
func Aligned(a, b []string) [][2]int {
	d := make([][]int, len(a)+1)
	for i := range d {
		d[i] = make([]int, len(b)+1)
		d[i][0] = i
	}
	for j := range d[0] {
		d[0][j] = j
	}
	for i := 1; i <= len(a); i++ {
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			d[i][j] = min(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
		}
	}
	var out [][2]int
	for i, j := len(a), len(b); i > 0 && j > 0; {
		switch {
		case a[i-1] == b[j-1] && d[i][j] == d[i-1][j-1]:
			i, j = i-1, j-1
			out = append(out, [2]int{i, j})
		case d[i][j] == d[i-1][j-1]+1:
			i, j = i-1, j-1
		case d[i][j] == d[i-1][j]+1:
			i--
		default:
			j--
		}
	}
	return out
}
