package libmatch

import (
	"runtime"
	"sync"
	"sync/atomic"
)

// fit is where one candidate's bytes are found: the index of the first start and the number of starts, counted no
// further than two.
type fit struct{ at, count int }

// add records that the start at index i fits.
func (f *fit) add(i int) {
	if f.count == 0 {
		f.at = i
	}
	if f.count < 2 {
		f.count++
	}
}

// shape is what candidates from signature stores must share for one hash of a start to serve them all: the length and
// the positions the relocations fill.
type shape struct {
	length int
	mask   string
}

// fitAll finds, for every candidate MatchWith considers, the starts its bytes fit. Candidates from signature stores of
// one shape share one hash per start, and the groups are shared between the processors. The result does not depend on
// the number of processors.
func fitAll(views [][]byte, cands []Candidate) []fit {
	fits := make([]fit, len(cands))
	var groups [][]int
	shapes := map[shape]int{}
	for i, c := range cands {
		if !considered(c) {
			continue
		}
		if c.Code != nil {
			groups = append(groups, []int{i})
			continue
		}
		key := shape{c.Length, maskKey(c.Mask)}
		g, ok := shapes[key]
		if !ok {
			g = len(groups)
			shapes[key] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], i)
	}
	shared(len(groups), func(g int, buf *[]byte) { fitGroup(views, cands, groups[g], fits, buf) })
	return fits
}

// shared runs work for each of n groups, shared between the processors. buf is scratch space one processor keeps
// from group to group.
func shared(n int, work func(group int, buf *[]byte)) {
	var next atomic.Int64
	var wg sync.WaitGroup
	for range runtime.GOMAXPROCS(0) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var buf []byte
			for {
				g := int(next.Add(1)) - 1
				if g >= n {
					return
				}
				work(g, &buf)
			}
		}()
	}
	wg.Wait()
}

// considered reports whether MatchWith compares c at all: it has bytes, and is long enough or is its whole section.
func considered(c Candidate) bool {
	size := c.Size()
	return size != 0 && (size >= MinBytes || c.Whole)
}

// maskKey is the mask as a comparable value.
func maskKey(mask []bool) string {
	b := make([]byte, len(mask))
	for i, m := range mask {
		if m {
			b[i] = 1
		}
	}
	return string(b)
}

// fitGroup fills fits for one group: a single candidate with its bytes, or store candidates of one shape. buf is the
// caller's scratch space.
func fitGroup(views [][]byte, cands []Candidate, group []int, fits []fit, buf *[]byte) {
	first := cands[group[0]]
	if first.Code != nil {
		f := &fits[group[0]]
		for i, v := range views {
			if first.fits(v) {
				f.add(i)
				if f.count > 1 {
					return
				}
			}
		}
		return
	}
	bySum := map[Sum]*fit{}
	for _, c := range group {
		bySum[cands[c].Sum] = &fit{}
	}
	if cap(*buf) < len(first.Mask) {
		*buf = make([]byte, len(first.Mask))
	}
	for i, v := range views {
		if len(v) < first.Length {
			continue
		}
		if f := bySum[sumInto((*buf)[:len(first.Mask)], v, first.Mask, nil)]; f != nil {
			f.add(i)
		}
	}
	for _, c := range group {
		fits[c] = *bySum[cands[c].Sum]
	}
}
