package permute

import (
	"errors"
	"math/rand"
	"slices"
	"sort"
	"strings"

	"reddington/internal/csrc"
)

// Measure is how near the code of one spelling is to the target's. Each kind of code has its own.
type Measure interface {
	// Same reports whether the instructions are the target's, in any order.
	Same() bool
	// Distance is how far they are from the target's.
	Distance() float64
	// Wrong says how much is wrong with the instruction at each offset that has something wrong with it.
	Wrong() map[int]float64
}

// Compiled is one spelling that compiled.
type Compiled struct {
	// Index is its place in the list that was compiled.
	Index int
	// Code is what the compiler made of it, measured against the target.
	Code Measure
	// Line is the source line that the instruction at an offset comes from, or 0. It may be nil.
	Line func(offset int) int
	// Equal asks the gate whether the function is the target's. The search calls it only when the instructions are the same.
	Equal func() bool
	// Fixed gives the spelling again with the names set right that only the target knows. The search asks for it when the
	// instructions are the same and the function is not equal. It may be nil.
	Fixed func() []string
}

// Compile compiles spellings and returns the ones that compiled. An error ends the search.
type Compile func(texts []string) ([]Compiled, error)

// ErrStop is what a Compile returns to end a search early. The search then gives back the nearest spelling it has.
var ErrStop = errors.New("the search is stopped")

// Options bound a search. The same options, drafts and compiler give the same result.
type Options struct {
	// Seed starts the random choices.
	Seed int64
	// Tries is how many spellings in a row may bring no progress before the search gives up.
	Tries int
	// Batch is how many spellings are compiled at once.
	Batch int
	// Furthest is the largest distance worth searching from.
	Furthest float64
	// Shake is how many spellings in a row may bring no progress when every change is made in order, which is what the
	// search does when chance has given up. 0 leaves it out.
	Shake int
	// Close is the largest distance worth that.
	Close float64
	// Loose is how much further off than the nearest a spelling may be whose changes are made too.
	Loose float64
	// Also spells a compiler's own variants of a source, which the exhaustive searches try on what they reach.
	Also func(string) []string
	// KeepMeaning makes every change with a rewrite that cannot change what the function does (the ones keepsMeaning
	// names). The search is then narrower, and what it leaves as the nearest spelling can be kept as a draft.
	KeepMeaning bool
}

// Result is what a search found.
type Result struct {
	// Source is the equal spelling when Found is set, else the nearest one. Empty when no draft compiled.
	Source string
	Found  bool
	// Near are the nearest spellings when none was found, for a caller that has something left to try: first those with the
	// target's instructions in another order, then the others.
	Near []string
	// First and Best are the distances of the nearest draft and of Source.
	First, Best float64
	// Tried counts the spellings compiled.
	Tried int
	// Shaken says that chance had given up when Source was found.
	Shaken bool
	// Left says what is still wrong with Source when it is not equal, if the measure can tell.
	Left string
	// Rewrites says of each rewrite how it did, by its name.
	Rewrites map[string]Record
}

// Record is how one rewrite did in a search.
type Record struct {
	// Tried counts the compiled spellings it had a part in, Nearer those of them that came nearer to the target.
	Tried, Nearer int
	// Kept counts the times it is among the steps from the draft to the result.
	Kept int
}

// Add is the record of both: what two searches tried, found nearer and kept, counted together.
func (r Record) Add(other Record) Record {
	return Record{Tried: r.Tried + other.Tried, Nearer: r.Nearer + other.Nearer, Kept: r.Kept + other.Kept}
}

// keep is how many of the nearest spellings the search goes on from.
const keep = 24

// mostNear is how many of the nearest spellings a Result names.
const mostNear = 12

// dropped is what a statement that is left out costs. Without that, the search takes a statement away whose code
// differs from the target's, such as a loop's step: the rest looks nearer, but it is no way to the target.
const dropped = 2.5

// longest is the longest source the search keeps, in bytes.
const longest = 24000

type entry struct {
	text string
	file *csrc.File
	far  float64
	heat []float64 // how much is wrong with the code of each statement, in the order of places
	from string    // the spelling it was made from, and how far that was
	by   []string  // the rewrites that made it of that one
	path []string  // those that made it of a draft
	was  float64
	key  string // which code it is
	made string // which code it was made of
	lost int    // how many statements were dropped on the way that the code had something for
	code Measure
}

// heat finds the statements whose code has what the target has not.
func heat(f *csrc.File, c Compiled) []float64 {
	if c.Line == nil {
		return nil
	}
	at := map[int]float64{}
	for off, w := range c.Code.Wrong() {
		at[c.Line(off)] += w
	}
	lines := f.Lines()
	ps := (&change{f: f}).places()
	out := make([]float64, len(ps))
	names := map[string]float64{}
	for i, p := range ps {
		// a statement's lines run up to where the next one begins, so the last one on or before a line owns it
		from, to := lines[p.stmt()], 1<<30
		if i+1 < len(ps) {
			to = lines[ps[i+1].stmt()]
		}
		for l, w := range at {
			if l >= from && l < to {
				out[i] += w
			}
		}
		if out[i] > 0 {
			for _, s := range slots(p) {
				if (*s.at).Op == csrc.Name {
					names[(*s.at).Text] += out[i]
				}
			}
		}
	}
	// The neighbours are often to blame, and so is the declaration of what a wrong statement uses.
	spread := append([]float64(nil), out...)
	for i, p := range ps {
		if i > 0 {
			spread[i-1] += 0.3 * out[i]
		}
		if i+1 < len(ps) {
			spread[i+1] += 0.3 * out[i]
		}
		if s := p.stmt(); s.Kind == csrc.Decl {
			spread[i] += 0.5 * names[s.Label]
		}
	}
	return spread
}

// Search looks for a spelling of the drafts that is the target's function.
func Search(o Options, drafts []*csrc.File, compile Compile) (Result, error) {
	r := rand.New(rand.NewSource(o.Seed)) //nolint:gosec // G404: choices that have to be repeatable, not secret
	var res Result
	var pool, better, latest []entry
	var near []string
	seen := map[string]bool{}
	res.Rewrites = map[string]Record{}
	note := func(names []string, add func(*Record)) {
		for i, name := range names {
			if !slices.Contains(names[:i], name) {
				n := res.Rewrites[name]
				add(&n)
				res.Rewrites[name] = n
			}
		}
	}
	count := func(e entry, nearer bool) {
		note(e.by, func(n *Record) {
			n.Tried++
			if nearer {
				n.Nearer++
			}
		})
	}
	kept := func(e entry) { note(e.path, func(n *Record) { n.Kept++ }) }
	var run func(batch []entry) (string, error)
	run = func(batch []entry) (string, error) {
		texts := make([]string, len(batch))
		for i, e := range batch {
			texts[i] = e.text
		}
		res.Tried += len(batch)
		done, err := compile(texts)
		if err != nil {
			return "", err
		}
		better, latest = nil, nil
		var fixed []entry
		for _, c := range done {
			e := batch[c.Index]
			if c.Code.Same() && c.Equal() {
				count(e, true)
				kept(e)
				return e.text, nil
			}
			if c.Code.Same() && c.Fixed != nil {
				for _, t := range c.Fixed() {
					if f, err := csrc.ParseWith(t, knownOf(e.file)); err == nil && !seen[t] {
						seen[t] = true
						fixed = append(fixed, entry{text: t, file: f, from: e.from, was: e.was, by: e.by, path: e.path, made: e.key, lost: e.lost})
					}
				}
			}
			if c.Code.Same() && len(near) < mostNear {
				near = append(near, e.text)
			}
			e.heat = heat(e.file, c)
			score(&e, c)
			pool, latest = append(pool, e), append(latest, e)
			count(e, e.far < e.was-0.1)
			if e.from != "" && e.far < e.was-0.1 {
				better = append(better, e)
			}
		}
		sort.SliceStable(better, func(i, j int) bool { return better[i].was-better[i].far > better[j].was-better[j].far })
		// Among equals the order is by lot. Kept in order of arrival, the first spellings at a distance would fill the pool
		// for good, and a walk along that distance, which is where most of a search spends its time, would end after
		// their children.
		r.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
		sort.SliceStable(pool, func(i, j int) bool { return pool[i].far < pool[j].far })
		if len(pool) > keep {
			pool = pool[:keep]
		}
		if len(fixed) > 0 {
			gained, all := better, latest
			text, err := run(fixed)
			better, latest = append(gained, better...), append(all, latest...)
			return text, err
		}
		return "", nil
	}
	found := func(text string) (Result, error) {
		res.Source, res.Found, res.Best = text, true, 0
		return res, nil
	}
	add := func(batch []entry, f *csrc.File) []entry {
		if t := f.String(); !seen[t] && len(t) <= longest {
			seen[t] = true
			batch = append(batch, entry{text: t, file: f})
		}
		return batch
	}
	var first []entry
	for _, d := range drafts {
		first = add(first, d)
		c := &change{f: d.Clone(), r: rand.New(rand.NewSource(o.Seed))} //nolint:gosec // G404: as above
		if mergeCopies(c) {
			tidy(c.f)
			first = add(first, c.f)
		}
		// Then what no random choice reaches soon: each pass alone, and all of them together.
		all := d.Clone()
		together := 0
		passes := seedPasses
		if o.KeepMeaning {
			passes = passes[:1] // the others were not shown to keep what a function does
		}
		for _, pass := range passes {
			c = &change{f: d.Clone(), r: rand.New(rand.NewSource(o.Seed))} //nolint:gosec // G404: as above
			if pass(c) {
				tidy(c.f)
				first = add(first, c.f)
			}
			c = &change{f: all, r: rand.New(rand.NewSource(o.Seed))} //nolint:gosec // G404: as above
			if pass(c) {
				together++
				all = c.f
			}
		}
		if together > 1 {
			tidy(all)
			first = add(first, all)
		}
	}
	for len(first) > 0 {
		n := min(o.Batch, len(first))
		text, err := run(first[:n])
		if errors.Is(err, ErrStop) {
			break
		}
		if err != nil {
			return res, err
		}
		if text != "" {
			return found(text)
		}
		first = first[n:]
	}
	if len(pool) == 0 {
		return res, nil
	}
	res.First = pool[0].far
	// The order of declarations sets where the compiler puts the locals. Chance seldom makes the few swaps that fit a frame,
	// and there are few enough to make each of them: from the nearest spelling, for as long as one comes nearer.
	for {
		base := pool[0]
		var sweep []entry
		for i := range declarationSwaps(&change{f: base.file}) {
			f := base.file.Clone()
			swapped(declarationSwaps(&change{f: f})[i])
			if t := f.String(); !seen[t] && len(t) <= longest {
				seen[t] = true
				by := []string{"reorder-decls"}
				sweep = append(sweep, entry{text: t, file: f, was: base.far, by: by, path: append(slices.Clone(base.path), by...)})
			}
		}
		for len(sweep) > 0 {
			n := min(o.Batch, len(sweep))
			text, err := run(sweep[:n])
			if errors.Is(err, ErrStop) {
				break
			}
			if err != nil {
				return res, err
			}
			if text != "" {
				return found(text)
			}
			sweep = sweep[n:]
		}
		if pool[0].far >= base.far {
			break
		}
	}
	// What came nearer can lead nowhere: a statement that was dropped does not come back. Half way through its patience the
	// search therefore starts again from the drafts, with the nearest spelling put aside.
	origin, nearest := append([]entry(nil), pool...), pool[0]
	best, idle, again := pool[0].far, 0, false
	for best <= o.Furthest && idle < o.Tries {
		if idle >= o.Tries/2 && !again {
			pool, again = append([]entry(nil), origin...), true
		}
		var batch []entry
		for _, e := range together(pool[0], better) {
			if len(batch) < o.Batch/2 && !seen[e.text] && len(e.text) <= longest {
				seen[e.text] = true
				e.from, e.was, e.made, e.lost = pool[0].text, pool[0].far, pool[0].key, pool[0].lost
				batch = append(batch, e)
			}
		}
		for n := 0; n < 4*o.Batch && len(batch) < o.Batch; n++ {
			from := pool[min(int(r.ExpFloat64()/0.35), len(pool)-1)]
			f, hot := from.file, from.heat
			var by []string
			for {
				g, name := (*csrc.File)(nil), ""
				if r.Intn(8) == 0 {
					g, name = mutateHelper(f, r)
				}
				if name == "" {
					g, name = mutate(f, hot, r, o.KeepMeaning)
				}
				if name != "" {
					f, hot = g, nil // the places have moved
					by = append(by, name)
				}
				if r.Float64() > 0.45 {
					break
				}
			}
			k := len(batch)
			if batch = add(batch, f); len(batch) > k {
				batch[k].from, batch[k].was, batch[k].made, batch[k].lost = from.text, from.far, from.key, from.lost
				batch[k].by, batch[k].path = by, append(slices.Clone(from.path), by...)
			}
		}
		if len(batch) == 0 {
			break
		}
		text, err := run(batch)
		if errors.Is(err, ErrStop) {
			break
		}
		if err != nil {
			return res, err
		}
		if text != "" {
			return found(text)
		}
		idle += len(batch)
		if pool[0].far < nearest.far {
			nearest = pool[0]
		}
		if pool[0].far < best-0.3 {
			best, idle, again = pool[0].far, 0, false
		}
	}
	if o.Shake > 0 && nearest.far <= o.Close {
		text, last, err := shake(o, append([]entry{nearest}, pool...), origin, seen, func(batch []entry) (string, []entry, error) {
			text, err := run(batch)
			return text, latest, err
		})
		if err != nil && !errors.Is(err, ErrStop) {
			return res, err
		}
		if text != "" {
			res.Shaken = true
			return found(text)
		}
		res.Shaken, nearest = last.far < nearest.far, last
	}
	res.Source, res.Best = nearest.text, nearest.far
	if x, ok := nearest.code.(Explained); ok {
		res.Left = x.Left()
	}
	kept(nearest)
	for _, e := range append([]entry{nearest}, pool...) {
		if len(near) < mostNear && !slices.Contains(near, e.text) {
			near = append(near, e.text)
		}
	}
	res.Near = near
	return res, nil
}

// cost is how hard a source is to read: its length, with a charge for each goto and each local.
func cost(text string) int {
	body := text
	if i := strings.Index(text, "\n{\n"); i >= 0 {
		body = text[i:]
	}
	n := len(strings.Join(strings.Fields(body), "")) + 25*strings.Count(body, "goto ")
	for _, l := range strings.Split(body, "\n") {
		if strings.HasPrefix(l, "    ") && !strings.ContainsAny(l, "(=") && strings.HasSuffix(l, ";") && strings.Count(strings.TrimSpace(l), " ") > 0 &&
			!strings.HasPrefix(strings.TrimSpace(l), "return") && !strings.HasPrefix(strings.TrimSpace(l), "goto") {
			n += 12
		}
	}
	return n
}

// Shorten looks for a simpler spelling of an equal source that is still equal. It gives up after o.Tries spellings that
// were no better.
func Shorten(o Options, source *csrc.File, compile Compile) (string, error) {
	r := rand.New(rand.NewSource(o.Seed)) //nolint:gosec // G404: as in Search
	now, text := source, source.String()
	least, seen := cost(text), map[string]bool{text: true}
	for idle := 0; idle < o.Tries; {
		var files []*csrc.File
		var texts []string
		for n := 0; n < 8*o.Batch && len(texts) < o.Batch; n++ {
			f := now
			for k := r.Intn(3); k >= 0; k-- {
				if g, name := Mutate(f, r); name != "" {
					f = g
				}
			}
			if t := f.String(); !seen[t] && cost(t) < least {
				seen[t] = true
				files, texts = append(files, f), append(texts, t)
			}
		}
		if len(texts) == 0 {
			idle += o.Batch
			continue
		}
		done, err := compile(texts)
		if errors.Is(err, ErrStop) {
			break
		}
		if err != nil {
			return "", err
		}
		idle += len(texts)
		for _, c := range done {
			if n := cost(texts[c.Index]); n < least && c.Equal() {
				least, now, text, idle = n, files[c.Index], texts[c.Index], 0
			}
		}
	}
	return text, nil
}
