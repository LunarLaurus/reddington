package similar

import (
	"regexp"
	"sort"
	"strings"

	"golang.org/x/arch/x86/x86asm"

	"reddington/internal/adapters/x86/twins"
)

// Line is one instruction of a function as Runs compares it.
type Line struct {
	// At is the offset in the function, Len the length in bytes.
	At, Len int
	// Exact is the instruction with its addresses masked. Loose also has no register names, stack offsets or jump
	// distances, which the same source gets differently inside another function.
	Exact, Loose string
}

var (
	stackSlot = regexp.MustCompile(`\[(e[sb]p)([+-](0x)?[0-9a-f]+)?\]`)
	register  = regexp.MustCompile(`\b(e?[abcd]x|[abcd][lh]|e?[sd]i|e?[sb]p)\b`)
	jumpBy    = regexp.MustCompile(`\.?[+-]0x[0-9a-f]+$`)
)

// Lines decodes a function into its instructions. ok is false when the bytes do not decode.
func Lines(code []byte, va uint32, inImage func(uint32) bool) ([]Line, bool) {
	shape, _, ok := twins.Mask(code, va, inImage)
	if !ok {
		return nil, false
	}
	var out []Line
	for at := 0; at < len(code); {
		inst, err := x86asm.Decode(code[at:], 32)
		if err != nil || inst.Len == 0 || inst.Op == 0 {
			return nil, false
		}
		text := x86asm.IntelSyntax(inst, 0, nil)
		exact := string(shape[at : at+inst.Len])
		if _, rel := inst.Args[0].(x86asm.Rel); rel {
			text = jumpBy.ReplaceAllString(text, " L")
			exact = text // the distance of a jump depends on what stands between
		}
		if exact != text && string(code[at:at+inst.Len]) != exact { // an address was masked
			text = regexp.MustCompile(`0x[0-9a-f]{6,8}`).ReplaceAllString(text, "A")
		}
		text = stackSlot.ReplaceAllString(text, "[S]")
		out = append(out, Line{At: at, Len: inst.Len, Exact: exact, Loose: register.ReplaceAllString(text, "R")})
		at += inst.Len
	}
	return out, true
}

// Run is a stretch of instructions of a target that a donor has too.
type Run struct {
	Target, Donor uint32
	// At and DonorAt are byte offsets in the two functions, Bytes the length in the target, Count in instructions.
	At, DonorAt, Bytes, Count int
	// Exact is true when the instructions agree with their registers and stack offsets.
	Exact bool
}

// commonness is how many places a shortest run may occur in before it says nothing: prologues, calls with pushes.
const commonness = 12

// Runs finds, for one target, the stretches of at least least instructions that a donor has too. It takes the longest
// first and gives each instruction of the target to one run.
func Runs(target uint32, lines []Line, donors map[uint32][]Line, least int) []Run {
	type pos struct {
		donor uint32
		at    int
	}
	key := func(l []Line) string {
		var b strings.Builder
		for _, x := range l {
			b.WriteString(x.Loose)
			b.WriteByte(';')
		}
		return b.String()
	}
	order := make([]uint32, 0, len(donors))
	for d := range donors {
		if d != target {
			order = append(order, d)
		}
	}
	sort.Slice(order, func(i, j int) bool { return order[i] < order[j] })
	index := map[string][]pos{}
	for _, d := range order {
		for i := 0; i+least <= len(donors[d]); i++ {
			k := key(donors[d][i : i+least])
			index[k] = append(index[k], pos{d, i})
		}
	}
	var found []Run
	for i := 0; i+least <= len(lines); i++ {
		at := index[key(lines[i:i+least])]
		if len(at) > commonness {
			continue
		}
		var best Run
		for _, p := range at {
			d := donors[p.donor]
			n, exact := 0, true
			for i+n < len(lines) && p.at+n < len(d) && lines[i+n].Loose == d[p.at+n].Loose {
				exact = exact && lines[i+n].Exact == d[p.at+n].Exact
				n++
			}
			if n > best.Count || (n == best.Count && exact && !best.Exact) {
				last := lines[i+n-1]
				best = Run{Target: target, Donor: p.donor, At: lines[i].At, DonorAt: d[p.at].At,
					Bytes: last.At + last.Len - lines[i].At, Count: n, Exact: exact}
			}
		}
		if best.Count > 0 {
			found = append(found, best)
		}
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].Bytes > found[j].Bytes })
	var out []Run
	var used [][2]int
next:
	for _, r := range found {
		for _, u := range used {
			if r.At < u[1] && r.At+r.Bytes > u[0] {
				continue next
			}
		}
		used = append(used, [2]int{r.At, r.At + r.Bytes})
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out
}
