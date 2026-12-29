// Two searches that try every change there is, where Search tries them at random. shake follows the nearest spelling
// and runs by itself when chance has given up; ByDepth goes a set number of rewrites deep and gives the same result
// each run.
package permute

import (
	"errors"
	"slices"
	"sort"

	"reddington/internal/csrc"
)

// Chance finds what many roads lead to. A near miss is often one certain change away from the target, or two, and a few
// hundred random ones can pass it by. Shake therefore makes every change there is, of the nearest spelling first.

// Keyed is a Measure that can say which code it measures. Spellings with one key are the same code.
type Keyed interface{ Key() string }

// Explained is a Measure that can say what is left to do.
type Explained interface{ Left() string }

func keyOf(m Measure, text string) string {
	if k, ok := m.(Keyed); ok {
		return k.Key()
	}
	return text
}

// allChanges lists every spelling one rewrite away from e. The rewrites take turns, so that a list cut short holds some
// of each. With keep it leaves out the rewrites that may change what the function does.
func allChanges(e entry, seen map[string]bool, keep bool) []entry {
	var lists [][]entry
	most := 0
	for _, w := range table {
		if w.tree == nil || w.long || keep && !keepsMeaning(w.name) {
			continue
		}
		l := changes(e.file, w, seen)
		lists, most = append(lists, l), max(most, len(l))
	}
	var out []entry
	for i := 0; i < most; i++ {
		for _, l := range lists {
			if i < len(l) && len(l[i].text) <= longest {
				x := l[i]
				x.from, x.was, x.made, x.lost = e.text, e.far, e.key, e.lost
				x.path = append(append([]string(nil), e.path...), x.by...)
				out = append(out, x)
			}
		}
	}
	return out
}

// sameCode is how many spellings of one code have their changes made. A rewrite that leaves the code as it is can still
// be the one that the next needs.
const sameCode = 6

// front holds the spellings that the shaking has met, by the code they compile to.
type front struct {
	at     map[string][]entry
	done   map[string]int  // how many of a code's spellings had their turn
	drafts map[string]bool // the codes of the drafts, which are worth it however far off they are
}

func (f *front) add(e entry) {
	if len(f.at[e.key]) < sameCode {
		f.at[e.key] = append(f.at[e.key], e)
	}
}

// next is a spelling that is no further off than most, or a draft: one of a code that had no turn before one of a code
// that had, and then the nearest.
func (f *front) next(most float64) (entry, bool) {
	best, found := "", false
	for k, l := range f.at {
		if n := f.done[k]; n == len(l) || l[n].far > most && !f.drafts[k] {
			continue
		}
		if !found || f.before(k, best) {
			best, found = k, true
		}
	}
	if !found {
		return entry{}, false
	}
	e := f.at[best][f.done[best]]
	f.done[best]++
	return e, true
}

func (f *front) before(a, b string) bool {
	if f.done[a] != f.done[b] {
		return f.done[a] < f.done[b]
	}
	if x, y := f.at[a][f.done[a]].far, f.at[b][f.done[b]].far; x != y {
		return x < y
	}
	return a < b
}

// shake makes every change of the nearest spelling, then of the next one, until one is equal or o.Shake spellings in a
// row brought nothing nearer. run compiles a batch and gives back what compiled. It returns the equal spelling, or "",
// and the nearest one.
func shake(o Options, start, drafts []entry, seen map[string]bool, run func([]entry) (string, []entry, error)) (string, entry, error) {
	f := &front{at: map[string][]entry{}, done: map[string]int{}, drafts: map[string]bool{}}
	for _, e := range start {
		f.add(e)
	}
	for _, e := range drafts {
		f.add(e)
		f.drafts[e.key] = true
	}
	nearest := start[0]
	var put [][]entry // what was left of a list when something nearer came up
	for idle := 0; idle < o.Shake; {
		var list []entry
		if n := len(put); n > 0 && f.done[nearest.key] > 0 { // what came up has had its turn
			list, put = put[n-1], put[:n-1]
		} else if e, ok := f.next(nearest.far + o.Loose); ok {
			list = append(spelled(o, e, seen), allChanges(e, seen, o.KeepMeaning)...)
		} else {
			break
		}
		for len(list) > 0 && idle < o.Shake {
			n := min(o.Batch, len(list))
			text, done, err := run(list[:n])
			if text != "" || err != nil {
				return text, nearest, err
			}
			list, idle = list[n:], idle+n
			before := nearest.far
			for _, d := range done {
				if f.add(d); d.far < nearest.far {
					nearest = d
				}
			}
			if nearest.far < before-0.3 { // go on from there first, but come back: what looks nearer can be the wrong way
				idle = 0
				if len(list) > 0 {
					put = append(put, list)
				}
				break
			}
		}
	}
	return "", nearest, nil
}

// score measures a compiled spelling: its distance, a charge for each statement that was dropped to get there, and of
// two equals the shorter first. Both exhaustive searches and the random one rank with it.
func score(e *entry, c Compiled) {
	e.code, e.key = c.Code, keyOf(c.Code, e.text)
	if slices.Contains(e.by, "drop-statement") && e.key != e.made {
		e.lost++
	}
	e.far = c.Code.Distance() + dropped*float64(e.lost) + float64(len(e.text))/50000
}

// spelled is e in each of the compiler's own ways of writing it (Options.Also).
func spelled(o Options, e entry, seen map[string]bool) []entry {
	if o.Also == nil {
		return nil
	}
	var out []entry
	for _, t := range o.Also(e.text) {
		if !seen[t] && len(t) <= longest {
			seen[t] = true
			x := e
			x.text, x.from, x.was, x.made, x.by = t, e.text, e.far, e.key, nil
			out = append(out, x)
		}
	}
	return out
}

// mostEquals and equalFar bound the spellings ByDepth goes on from because none is nearer than another.
const (
	mostEquals = 60
	equalFar   = 0.05
)

// ByDepth tries every change there is, where Search tries changes at random: all one-rewrite changes of the drafts,
// then all changes of the beam nearest of those, depth times. It finds what is a rewrite or two away, and the same way
// each run.
func ByDepth(o Options, drafts []*csrc.File, compile Compile, beam, depth int) (Result, error) {
	var res Result
	var level []entry
	seen := map[string]bool{}
	for _, d := range drafts {
		if t := d.String(); !seen[t] && len(t) <= longest {
			seen[t] = true
			level = append(level, entry{text: t, file: d})
		}
	}
	for step := 0; step <= depth && len(level) > 0; step++ {
		var pool []entry
		// try compiles the entries and reports whether one of them is the function.
		try := func(entries []entry) (bool, error) {
			for from := 0; from < len(entries); from += max(o.Batch, 1) {
				batch := entries[from:min(from+max(o.Batch, 1), len(entries))]
				texts := make([]string, len(batch))
				for i, e := range batch {
					texts[i] = e.text
				}
				res.Tried += len(batch)
				done, err := compile(texts)
				if err != nil {
					return false, err
				}
				for _, c := range done {
					e := batch[c.Index]
					if c.Code.Same() && c.Equal() {
						res.Source, res.Found, res.Best = e.text, true, 0
						return true, nil
					}
					score(&e, c)
					pool = append(pool, e)
				}
			}
			return false, nil
		}
		found, err := try(level)
		if !found && err == nil && o.Also != nil {
			sort.SliceStable(pool, func(i, j int) bool { return pool[i].far < pool[j].far })
			var spelled []entry
			for _, e := range pool[:min(beam, len(pool))] {
				for _, t := range o.Also(e.text) {
					if !seen[t] {
						seen[t] = true
						spelled = append(spelled, entry{text: t, file: e.file})
					}
				}
			}
			compiled := len(pool)
			found, err = try(spelled)
			pool = pool[:compiled] // the variants have no tree of their own to go on from
		}
		if errors.Is(err, ErrStop) {
			return res, nil
		}
		if found || err != nil {
			return res, err
		}
		sort.SliceStable(pool, func(i, j int) bool { return pool[i].far < pool[j].far })
		if len(pool) == 0 {
			return res, nil
		}
		if step == 0 {
			res.First = pool[0].far
		}
		if res.Source == "" || pool[0].far < res.Best {
			res.Source, res.Best, res.Left = pool[0].text, pool[0].far, ""
			if x, ok := pool[0].code.(Explained); ok {
				res.Left = x.Left()
			}
		}
		// Spellings with the very same instructions cannot be ranked, so all of them go on, to a bound.
		n := min(beam, len(pool))
		for n < len(pool) && n < mostEquals && pool[n].far < pool[0].far+equalFar {
			n++
		}
		pool = pool[:n]
		level = nil
		if step < depth {
			for _, e := range pool {
				level = append(level, allChanges(e, seen, o.KeepMeaning)...)
			}
		}
	}
	return res, nil
}
