package foreign

import (
	"regexp"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/draft"
)

// said is what a source says that its code has to show.
type said struct {
	labels  []uint32
	calls   map[string]bool // functions of the project
	globals map[string]bool
	numbers map[int64]int
}

// labelled matches the names that keep an address inside the function: a label or a switch.
var labelled = regexp.MustCompile(`^(?:LAB|joined_r0x|switchD|code_r0x)_?([0-9a-f]{8})$`)

func (h *Header) says(f *File, project map[string]*File) *said {
	s := &said{calls: map[string]bool{}, globals: map[string]bool{}, numbers: map[int64]int{}}
	for i, t := range f.body {
		if t.kind == '0' {
			if v, err := strconv.ParseInt(strings.TrimRight(t.text, "UuLl"), 0, 64); err == nil && v > 9 {
				s.numbers[v]++
			}
			continue
		}
		if t.kind != 'a' || member(f.body, i) {
			continue
		}
		if m := labelled.FindStringSubmatch(t.text); m != nil && i+1 < len(f.body) && f.body[i+1].text == ":" {
			if v, err := strconv.ParseUint(m[1], 16, 32); err == nil {
				s.labels = append(s.labels, uint32(v))
			}
		} else if project[t.text] != nil {
			s.calls[t.text] = true
		} else if h.globals[t.text] != nil {
			s.globals[t.text] = true
		}
	}
	return s
}

// Pairs finds the function of a program that each source was decompiled from. A label that kept its address settles it,
// and what a settled function calls, or is called by, narrows down the others.
func (h *Header) Pairs(files []*File, code map[uint32]*draft.Facts) (functions, globals map[string]uint32) {
	project := map[string]*File{}
	var names []string
	for _, f := range files {
		if project[f.Name] == nil {
			names = append(names, f.Name)
		}
		project[f.Name] = f
	}
	sort.Strings(names)
	say := map[string]*said{}
	calledBy := map[string][]string{}
	for _, n := range names {
		say[n] = h.says(project[n], project)
		for c := range say[n].calls {
			calledBy[c] = append(calledBy[c], n)
		}
	}
	var entries []uint32
	owner := map[uint32][]uint32{}
	callers, calls := map[uint32]map[uint32]bool{}, map[uint32]map[uint32]bool{}
	for a := range code {
		entries = append(entries, a)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i] < entries[j] })
	for _, a := range entries {
		for _, at := range code[a].At {
			owner[at] = append(owner[at], a)
		}
		calls[a] = map[uint32]bool{}
		for _, c := range code[a].Calls {
			calls[a][c] = true
			if callers[c] == nil {
				callers[c] = map[uint32]bool{}
			}
			callers[c][a] = true
		}
	}
	functions = map[string]uint32{}
	taken := map[uint32]bool{}
	settle := func(n string, a uint32) bool {
		if _, ok := functions[n]; ok || taken[a] {
			return false
		}
		functions[n], taken[a] = a, true
		return true
	}
	for _, n := range names {
		count := map[uint32]int{}
		for _, l := range say[n].labels {
			for _, a := range owner[l] {
				count[a]++
			}
		}
		best, most, ties := uint32(0), 0, 0
		for _, a := range entries {
			if k := count[a]; k > most {
				best, most, ties = a, k, 1
			} else if k == most && k > 0 {
				ties++
				if len(callers[a]) > 0 && len(callers[best]) == 0 { // the other is a block that lies apart
					best, ties = a, 1
				} else if len(callers[a]) == 0 && len(callers[best]) > 0 {
					ties--
				}
			}
		}
		if most > 0 && ties == 1 && most*10 >= 6*len(say[n].labels) {
			settle(n, best)
		}
	}
	for round := 0; round < 40; round++ {
		found := 0
		for _, n := range names {
			if _, ok := functions[n]; ok {
				continue
			}
			var can map[uint32]bool
			evidence := 0
			narrow := func(by map[uint32]bool) {
				evidence++
				next := map[uint32]bool{}
				for a := range by {
					if !taken[a] && code[a] != nil && (can == nil || can[a]) {
						next[a] = true
					}
				}
				can = next
			}
			for _, c := range calledBy[n] {
				if a, ok := functions[c]; ok {
					narrow(calls[a])
				}
			}
			for c := range say[n].calls {
				if a, ok := functions[c]; ok {
					narrow(callers[a])
				}
			}
			best, first, second := uint32(0), -1e9, -1e9
			for _, a := range entries {
				if !can[a] {
					continue
				}
				s := alike(say[n].numbers, code[a].Numbers) - 0.05*float64(max(len(calls[a])-len(say[n].calls), len(say[n].calls)-len(calls[a])))
				if s > first {
					best, first, second = a, s, first
				} else if s > second {
					second = s
				}
			}
			lead := 0.15
			if evidence < 2 {
				lead = 0.25
			}
			if len(can) == 1 && (evidence >= 2 || first > 0.3) || len(can) > 1 && first > second+lead && first > 0.2 {
				if settle(n, best) {
					found++
				}
			}
		}
		if found == 0 {
			break
		}
	}
	return functions, pairGlobals(names, say, functions, code, entries)
}

// alike is the share of two sets of constants that they have in common.
func alike(a, b map[int64]int) float64 {
	common, all := 0, 0
	for k, n := range a {
		common += min(n, b[k])
		all += max(n, b[k])
	}
	for k, n := range b {
		if a[k] == 0 {
			all += n
		}
	}
	if all == 0 {
		return 0.5
	}
	return float64(common) / float64(all)
}

// pairGlobals gives a variable the address that the settled functions which use it share, and that few others use.
func pairGlobals(names []string, say map[string]*said, functions map[string]uint32, code map[uint32]*draft.Facts, entries []uint32) map[string]uint32 {
	settled := map[uint32]bool{}
	for _, a := range functions {
		settled[a] = true
	}
	users := map[uint32]int{} // of the settled functions
	for _, a := range entries {
		if settled[a] {
			for d := range code[a].Data {
				users[d]++
			}
		}
	}
	use := map[string][]uint32{}
	var list []string
	for _, n := range names {
		if a, ok := functions[n]; ok {
			for g := range say[n].globals {
				if use[g] == nil {
					list = append(list, g)
				}
				use[g] = append(use[g], a)
			}
		}
	}
	sort.Strings(list)
	out, taken := map[string]uint32{}, map[uint32]bool{}
	for round := 0; round < 12; round++ {
		found := false
		for _, g := range list {
			if _, ok := out[g]; ok {
				continue
			}
			count := map[uint32]int{}
			for _, a := range use[g] {
				for d := range code[a].Data {
					if !taken[d] {
						count[d]++
					}
				}
			}
			best, first, second := uint32(0), 0.0, 0.0
			for d, k := range count {
				s := float64(k) / float64(len(use[g])) * float64(k) / float64(max(k, users[d]))
				if s > first || s == first && d < best {
					if s > first {
						second = first
					}
					best, first = d, s
				} else if s > second {
					second = s
				}
				if s == first && d != best {
					second = s
				}
			}
			if first > 0.55 && (len(count) == 1 || first > second+0.12) {
				out[g], taken[best], found = best, true, true
			}
		}
		if !found {
			break
		}
	}
	return out
}
