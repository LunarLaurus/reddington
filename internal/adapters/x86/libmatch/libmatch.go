// Package libmatch finds where the modules of an OMF library sit in a program: each module's code is compared with
// every offset of a target segment, outside the bytes its fixups fill, the way the linker would have copied it in. Match
// (names.go) does the same for the functions of a 32-bit program and names them.
package libmatch

import (
	"fmt"
	"slices"
	"sort"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/omf"
)

// Verdict says what was found for one code segment of a module.
type Verdict int

// The verdicts.
const (
	// Placed: the code equals the target at exactly one offset.
	Placed Verdict = iota
	// Ambiguous: it equals the target at more than one offset.
	Ambiguous
	// Absent: it equals the target nowhere.
	Absent
	// TooShort: it is shorter than MinBytes, so a place it equals would mean little; it is not searched.
	TooShort
	// Unreadable: the module does not parse as an object.
	Unreadable
)

// MinBytes is the shortest code segment that is searched.
const MinBytes = 8

// maxPlaces is how many offsets are kept for an ambiguous segment.
const maxPlaces = 2

// Placement is what was found for one code segment of one module.
type Placement struct {
	Module  string
	Segment string
	Bytes   int
	Verdict Verdict
	// At holds the offsets of the target where the code equals it: one when placed, at most two when ambiguous.
	At []int
	// Detail says why a module is unreadable.
	Detail string
}

// Shape is one code segment of one module of a 16-bit library, as Place compares it.
type Shape struct {
	Module string
	Name   string
	// Code is the segment's bytes; nil when the shape comes from a signature store, which holds Length and Sum instead.
	Code   []byte
	Length int
	Sum    Sum
	// Mask marks the bytes a fixup fills.
	Mask []bool
	// NearCalls are the offsets of the far-call opcodes the linker may have made near.
	NearCalls []int
	// Unreadable says why the module does not parse; such a shape has no segment.
	Unreadable string
}

// Size is the segment's length in bytes.
func (s Shape) Size() int {
	if s.Code != nil {
		return len(s.Code)
	}
	return s.Length
}

// Shapes lists the code segments of the modules, in their order, with one entry for each module that does not parse.
func Shapes(mods []omf.Module) []Shape {
	var out []Shape
	for _, m := range mods {
		obj, err := omf.Parse(m.Data)
		if err != nil {
			out = append(out, Shape{Module: m.Name, Unreadable: err.Error()})
			continue
		}
		for _, s := range obj.Segments {
			if !s.Code || s.Communal || len(s.Data) == 0 {
				continue
			}
			out = append(out, Shape{Module: m.Name, Name: s.Name, Code: s.Data, Mask: s.Mask, NearCalls: nearCalls(s)})
		}
	}
	return out
}

// Place searches target for the code of each module: one placement per code segment, in the modules' order, and one
// for each module that does not parse.
func Place(mods []omf.Module, target []byte) []Placement { return PlaceShapes(Shapes(mods), target) }

// PlaceShapes is Place for the shapes of libraries, read from them or from their signature stores.
func PlaceShapes(shapes []Shape, target []byte) []Placement {
	at := findAll(target, shapes)
	var out []Placement
	for n, s := range shapes {
		if s.Unreadable != "" {
			out = append(out, Placement{Module: s.Module, Verdict: Unreadable, Detail: s.Unreadable})
			continue
		}
		p := Placement{Module: s.Module, Segment: s.Name, Bytes: s.Size()}
		if s.Size() < MinBytes {
			p.Verdict = TooShort
		} else {
			p.At = at[n]
			switch len(p.At) {
			case 0:
				p.Verdict = Absent
			case 1:
				p.Verdict = Placed
			default:
				p.Verdict = Ambiguous
			}
		}
		out = append(out, p)
	}
	return out
}

// placing is what store shapes must share for one hash of an offset to serve them all.
type placing struct {
	shape
	near string
}

// findAll is find for every shape that is searched, in the shapes' order. Shapes from signature stores that share a
// length, a mask and far-call positions share one hash per offset, and the groups are shared between the processors.
func findAll(target []byte, shapes []Shape) [][]int {
	at := make([][]int, len(shapes))
	var groups [][]int
	keys := map[placing]int{}
	for i, s := range shapes {
		if s.Unreadable != "" || s.Size() < MinBytes {
			continue
		}
		if s.Code != nil {
			groups = append(groups, []int{i})
			continue
		}
		key := placing{shape{s.Length, maskKey(s.Mask)}, fmt.Sprint(s.NearCalls)}
		g, ok := keys[key]
		if !ok {
			g = len(groups)
			keys[key] = g
			groups = append(groups, nil)
		}
		groups[g] = append(groups[g], i)
	}
	shared(len(groups), func(g int, buf *[]byte) {
		group := groups[g]
		first := shapes[group[0]]
		if first.Code != nil {
			at[group[0]] = find(target, first)
			return
		}
		bySum := map[Sum][]int{}
		for _, n := range group {
			bySum[shapes[n].Sum] = nil
		}
		if cap(*buf) < len(first.Mask) {
			*buf = make([]byte, len(first.Mask))
		}
		for i := 0; i+first.Length <= len(target); i++ {
			sum := sumInto((*buf)[:len(first.Mask)], target[i:], first.Mask, first.NearCalls)
			if places, ok := bySum[sum]; ok && len(places) < maxPlaces {
				bySum[sum] = append(places, i)
			}
		}
		for _, n := range group {
			at[n] = slices.Clone(bySum[shapes[n].Sum])
		}
	})
	return at
}

// opCallFar and opNop are the opcodes of a far call and of the nop the linker puts in its place when it makes the call
// near (nop, push cs, call near).
const (
	opCallFar = 0x9a
	opNop     = 0x90
)

// nearCalls returns the offsets of the far-call opcodes of a segment whose target the linker may have made near: the
// opcode before a fixup that writes a far pointer.
func nearCalls(s *object.Segment) []int {
	var out []int
	for _, f := range s.Fixups {
		if at := int(f.Offset) - 1; f.Kind == object.FixupPointer && at >= 0 && at < len(s.Data) && s.Data[at] == opCallFar {
			out = append(out, at)
		}
	}
	return out
}

// find returns the offsets of target where the shape is at every byte its mask does not cover, at most maxPlaces of them.
// At an offset of NearCalls the target may hold the nop of a far call the linker made near instead of the opcode.
// s has its bytes; findAll searches the shapes of signature stores.
func find(target []byte, s Shape) []int {
	nearCall := make(map[int]bool, len(s.NearCalls))
	for _, at := range s.NearCalls {
		nearCall[at] = true
	}
	var at []int
	for i := 0; i+s.Size() <= len(target); i++ {
		same := true
		for j, b := range s.Code {
			if nearCall[j] && target[i+j] == opNop {
				continue
			}
			if (j >= len(s.Mask) || !s.Mask[j]) && target[i+j] != b {
				same = false
				break
			}
		}
		if same {
			if at = append(at, i); len(at) == maxPlaces {
				break
			}
		}
	}
	return at
}

// Covered joins the placed segments into ranges of the target, [start, end), in order. Touching or overlapping
// placements join; ambiguous ones are left out.
func Covered(ps []Placement) [][2]int {
	var spans [][2]int
	for _, p := range ps {
		if p.Verdict == Placed {
			spans = append(spans, [2]int{p.At[0], p.At[0] + p.Bytes})
		}
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i][0] < spans[j][0] })
	var out [][2]int
	for _, s := range spans {
		if n := len(out); n > 0 && s[0] <= out[n-1][1] {
			if s[1] > out[n-1][1] {
				out[n-1][1] = s[1]
			}
			continue
		}
		out = append(out, s)
	}
	return out
}
