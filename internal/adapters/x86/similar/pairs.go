package similar

import "reddington/internal/adapters/x86/twins"

// PairRefs pairs the addresses of a run: for each, the one the donor's instruction holds and the one the target's holds at
// the same place. The references are those of the two whole functions.
func PairRefs(r Run, target, donor []Line, targetRefs, donorRefs []twins.Ref) [][2]uint32 {
	start := func(lines []Line, at int) int {
		for i, l := range lines {
			if l.At == at {
				return i
			}
		}
		return len(lines)
	}
	t, d := start(target, r.At), start(donor, r.DonorAt)
	var out [][2]uint32
	for n := 0; n < r.Count && t+n < len(target) && d+n < len(donor); n++ {
		tl, dl := target[t+n], donor[d+n]
		for _, x := range donorRefs {
			if x.Offset < dl.At || x.Offset >= dl.At+dl.Len {
				continue
			}
			for _, y := range targetRefs {
				if y.Offset-tl.At == x.Offset-dl.At && y.Len == x.Len {
					out = append(out, [2]uint32{x.Target, y.Target})
				}
			}
		}
	}
	return out
}
