// Package libmatch finds where the modules of an OMF library sit in a program: each module's code is compared with
// every offset of a target segment, outside the bytes its fixups fill, the way the linker would have copied it in. Match
// (names.go) does the same for the functions of a 32-bit program and names them.
package libmatch

import (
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

// Place searches target for the code of each module: one placement per code segment, in the modules' order, and one
// for each module that does not parse.
func Place(mods []omf.Module, target []byte) []Placement {
	var out []Placement
	for _, m := range mods {
		obj, err := omf.Parse(m.Data)
		if err != nil {
			out = append(out, Placement{Module: m.Name, Verdict: Unreadable, Detail: err.Error()})
			continue
		}
		for _, s := range obj.Segments {
			if !s.Code || s.Communal || len(s.Data) == 0 {
				continue
			}
			p := Placement{Module: m.Name, Segment: s.Name, Bytes: len(s.Data)}
			switch {
			case len(s.Data) < MinBytes:
				p.Verdict = TooShort
			default:
				p.At = find(target, s.Data, s.Mask, nearCalls(s))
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
	}
	return out
}

// opCallFar and opNop are the opcodes of a far call and of the nop the linker puts in its place when it makes the call
// near (nop, push cs, call near).
const (
	opCallFar = 0x9a
	opNop     = 0x90
)

// nearCalls returns the offsets of the far-call opcodes of a segment whose target the linker may have made near: the
// opcode before a fixup that writes a far pointer.
func nearCalls(s *object.Segment) map[int]bool {
	out := map[int]bool{}
	for _, f := range s.Fixups {
		if at := int(f.Offset) - 1; f.Kind == object.FixupPointer && at >= 0 && at < len(s.Data) && s.Data[at] == opCallFar {
			out[at] = true
		}
	}
	return out
}

// find returns the offsets of target where code equals it at every byte mask does not cover, at most maxPlaces of them.
// At an offset of nearCall the target may hold the nop of a far call the linker made near instead of the opcode.
func find(target, code []byte, mask []bool, nearCall map[int]bool) []int {
	var at []int
	for i := 0; i+len(code) <= len(target); i++ {
		same := true
		for j, b := range code {
			if nearCall[j] && target[i+j] == opNop {
				continue
			}
			if (j >= len(mask) || !mask[j]) && target[i+j] != b {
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
