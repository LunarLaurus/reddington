package permute

import (
	"fmt"

	"reddington/internal/csrc"
	"reddington/internal/engine"
)

// FunctionKind is the kind of the generator that lists every change of one function's source. A project of whole files calls
// its own list by the same name: which of the two a project gets follows from its gate.
const FunctionKind = "permute"

// mostChoices ends the list of one rewrite. No rewrite of a function of ordinary length comes near it.
const mostChoices = 20000

// every is the chooser that answers in order. The first run takes the first answer everywhere; each next one takes the answer
// after the last at the last choice that has one, so all the runs together make every choice there is, once.
type every struct {
	picks, sizes []int
	at           int
}

func (e *every) Intn(n int) int {
	if e.at == len(e.picks) {
		e.picks, e.sizes = append(e.picks, 0), append(e.sizes, n)
	}
	e.at++
	return e.picks[e.at-1]
}

// Float64 is asked only by a search that knows where the code is wrong.
func (e *every) Float64() float64 { return 0 }

// next goes on to the next answers, and reports whether there are any.
func (e *every) next() bool {
	e.picks, e.sizes = e.picks[:e.at], e.sizes[:e.at] // a later choice may not have come up this time
	for n := len(e.picks) - 1; n >= 0; n-- {
		if e.picks[n]++; e.picks[n] < e.sizes[n] {
			e.picks, e.sizes, e.at = e.picks[:n+1], e.sizes[:n+1], 0
			return true
		}
	}
	return false
}

// changes lists what one rewrite makes of f, each text once.
func changes(f *csrc.File, w rewrite, seen map[string]bool) []entry {
	var out []entry
	e := &every{}
	for n := 0; n < mostChoices; n++ {
		c := &change{f: f.Clone(), r: e}
		if w.tree(c) {
			tidy(c.f)
			if t := c.f.String(); !seen[t] {
				seen[t] = true
				out = append(out, entry{text: t, file: c.f, by: []string{w.name}})
			}
		}
		if !e.next() {
			break
		}
	}
	return out
}

// Function lists every change that one rewrite makes of the source of one function. Its candidates touch that file alone, so
// the gate that compares the function judges all of what a candidate changes.
//
// A change need not keep the meaning, as the table says. The gate must therefore compare every byte, as an x86 project's does.
type Function struct {
	source string
	made   []made
	why    string
}

type made struct {
	rewrite string
	number  int
	text    string
}

// NewFunction reads the source at path source of the base tree and lists its changes.
func NewFunction(base map[string][]byte, source string) (*Function, error) {
	raw, ok := base[source]
	if !ok {
		return nil, fmt.Errorf("permute: the tree holds no %s", source)
	}
	g := &Function{source: source}
	if tok := ContainsForbidden(raw); tok != "" {
		g.why = fmt.Sprintf("the source has %q, which no candidate may have", tok)
		return g, nil
	}
	f, err := csrc.Parse(string(raw))
	if err != nil {
		g.why = "the source does not read as one function of plain C: " + err.Error()
		return g, nil
	}
	seen := map[string]bool{string(raw): true, f.String(): true}
	for _, w := range table {
		if w.tree == nil || w.long {
			continue
		}
		for i, e := range changes(f, w, seen) {
			g.made = append(g.made, made{w.name, i, e.text})
		}
	}
	return g, nil
}

// Kind implements engine.Generator.
func (g *Function) Kind() string { return FunctionKind }

// Why says why there are no candidates, or is empty.
func (g *Function) Why() string { return g.why }

// Generate returns the positions of the list where pos%shardCount == shardIndex.
func (g *Function) Generate(baseHash string, shardIndex, shardCount int) ([]engine.Candidate, error) {
	if err := checkShard(g.Kind(), shardIndex, shardCount); err != nil {
		return nil, err
	}
	tag, safe := hashTag(baseHash), sanitise(g.source)
	var out []engine.Candidate
	for pos := shardIndex; pos < len(g.made); pos += shardCount {
		m := g.made[pos]
		out = append(out, engine.Candidate{
			Name:  fmt.Sprintf("%s-%s-%s-%s-%d", g.Kind(), tag, m.rewrite, safe, m.number),
			Kind:  g.Kind(),
			Files: map[string][]byte{g.source: []byte(m.text)},
		})
	}
	return out, nil
}

var _ engine.Generator = (*Function)(nil)
