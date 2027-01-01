// Package identify ranks the toolsets a program may have been built with, by how many of its functions each toolset's
// signature stores name. A store holds no byte of a library; see the libmatch package for what it does hold.
package identify

import (
	"encoding/binary"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"reddington/internal/adapters/x86/libmatch"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
)

// Toolset is one toolset's signature stores: the directory's name and the libraries read from it.
type Toolset struct {
	Name      string
	Libraries []libmatch.Library
}

// Score is what one toolset's stores found in a program.
type Score struct {
	Toolset string
	// Matched is the number of program functions named; for a 16-bit program, the number of library code segments
	// placed.
	Matched int
	// Only is how many of those places no other toolset named or filled: what tells this toolset from the others.
	Only int
	// Bytes is the number of program bytes the placed segments cover; 0 for a 32-bit program.
	Bytes int
}

// storeSuffix is the file name ending libmatch gives a signature store.
const storeSuffix = ".sig.gz"

// LoadStores reads the signature stores below dir: one directory per toolset, each holding NAME.sig.gz files. A
// directory with no store is left out, and the toolsets are in name order.
func LoadStores(dir string) ([]Toolset, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []Toolset
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		files, err := os.ReadDir(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		set := Toolset{Name: e.Name()}
		for _, f := range files {
			if f.IsDir() || !strings.HasSuffix(strings.ToLower(f.Name()), storeSuffix) {
				continue
			}
			p := filepath.Join(dir, e.Name(), f.Name())
			data, err := os.ReadFile(p) //nolint:gosec // G304: the stores folder is the caller's choice
			if err != nil {
				return nil, err
			}
			lib, err := libmatch.DecodeStore(data)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", p, err)
			}
			set.Libraries = append(set.Libraries, lib)
		}
		if len(set.Libraries) > 0 {
			out = append(out, set)
		}
	}
	return out, nil
}

// Serves reports whether a store can say anything about a program of the given width, 16 or 32. A 16-bit program is
// matched by segments and a 32-bit one by functions, and a store that records another width serves neither; one that
// records no width is taken on what it holds.
func Serves(sets []Toolset, bits int) bool {
	for _, set := range sets {
		for _, lib := range set.Libraries {
			holds := len(lib.Functions)
			if bits == 16 {
				holds = len(lib.Segments)
			}
			if holds > 0 && (lib.Bits == 0 || lib.Bits == bits) {
				return true
			}
		}
	}
	return false
}

// codeSection is IMAGE_SCN_CNT_CODE.
const codeSection = 0x20

// CallTargets lists the addresses that near calls of the code sections land on, inside those sections, in order: the
// function starts of a program that has no table of them. A byte that only looks like a call adds an address that no
// library function fits.
func CallTargets(img *pe.Image) []uint32 {
	type span struct {
		va   uint32
		data []byte
	}
	var code []span
	for _, s := range img.Sections {
		size := s.RawSize
		if s.VirtualSize != 0 && s.VirtualSize < size {
			size = s.VirtualSize
		}
		if s.Characteristics&codeSection == 0 || size == 0 {
			continue
		}
		data, err := img.ReadAt(s.VA, int(size))
		if err != nil {
			continue
		}
		code = append(code, span{s.VA, data})
	}
	inCode := func(a uint32) bool {
		for _, s := range code {
			if a >= s.va && int(a-s.va) < len(s.data) {
				return true
			}
		}
		return false
	}
	seen := map[uint32]bool{}
	var out []uint32
	for _, s := range code {
		for i := 0; i+5 <= len(s.data); i++ {
			if s.data[i] != 0xe8 {
				continue
			}
			// The displacement and the sum wrap on purpose: an address is a 32-bit quantity.
			target := s.va + uint32(i) + 5 + binary.LittleEndian.Uint32(s.data[i+1:]) //nolint:gosec // G115: wrapping sum
			if !seen[target] && inCode(target) {
				seen[target] = true
				out = append(out, target)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

// RankPE names the functions at starts with each toolset in turn and ranks the toolsets. window gives the program's
// bytes from a start, at most the longest candidate of the toolset.
func RankPE(starts []uint32, window func(longest int) libmatch.Window, sets []Toolset) []Score {
	found := make([]map[uint32]int, len(sets))
	for i, set := range sets {
		var cands []libmatch.Candidate
		longest := 0
		for _, lib := range set.Libraries {
			for _, c := range lib.Functions {
				cands = append(cands, c)
				longest = max(longest, c.Size())
			}
		}
		found[i] = map[uint32]int{}
		for _, r := range libmatch.Match(starts, window(longest), cands).Rows {
			found[i][r.Address] = 0
		}
	}
	return rank(sets, found)
}

// RankNE places each toolset's code segments in the program's code segments and ranks the toolsets.
func RankNE(img *ne.Image, sets []Toolset) []Score {
	found := make([]map[uint64]int, len(sets))
	for i, set := range sets {
		var shapes []libmatch.Shape
		for _, lib := range set.Libraries {
			shapes = append(shapes, lib.Segments...)
		}
		found[i] = map[uint64]int{}
		for n, seg := range img.Segments {
			if !seg.Code {
				continue
			}
			for _, p := range libmatch.PlaceShapes(shapes, seg.Data) {
				if p.Verdict == libmatch.Placed {
					place := uint64(n)<<32 | uint64(p.At[0]) //nolint:gosec // G115: a segment number and an offset
					found[i][place] = max(found[i][place], p.Bytes)
				}
			}
		}
	}
	return rank(sets, found)
}

// rank counts each toolset's places, those no other toolset has and their bytes, and orders the toolsets: most places
// first, then most places of its own, then by name.
func rank[K comparable](sets []Toolset, found []map[K]int) []Score {
	holders := map[K]int{}
	for _, places := range found {
		for p := range places {
			holders[p]++
		}
	}
	out := make([]Score, len(sets))
	for i, set := range sets {
		out[i] = Score{Toolset: set.Name, Matched: len(found[i])}
		for p, bytes := range found[i] {
			out[i].Bytes += bytes
			if holders[p] == 1 {
				out[i].Only++
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Matched != b.Matched {
			return a.Matched > b.Matched
		}
		if a.Only != b.Only {
			return a.Only > b.Only
		}
		return a.Toolset < b.Toolset
	})
	return out
}
