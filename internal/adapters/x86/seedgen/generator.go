package seedgen

import (
	"fmt"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/engine"
)

// GeneratorKind is the generator kind a project lists in [work].generators for the readers.
const GeneratorKind = "seeds"

// Generator is the worker's seeds generator: the reader candidates of one open function, each the whole source file of
// the function, in the fixed order For gives them (forms, then switch sets).
type Generator struct {
	candidates []engine.Candidate
	why        string
}

// NewGenerator reads the open function at address, whose gap bytes in the target are gapCode, and builds its candidates
// for the source path source in the base tree under the switch sets sets. A source the base tree already holds with a
// MATCH header gets none. Only candidates the project's pinned gate command can judge alone are kept: one source file of
// one function, with no symbols of its own and no further function (those kinds stay with the rounds command, which adds
// them to the symbol map). A function no reader takes, or whose code has no straight-line end, gets none.
func NewGenerator(base map[string][]byte, source string, address uint32, gapCode []byte, img *pe.Image,
	sets []string) (*Generator, error) {
	if source == "" {
		return nil, fmt.Errorf("x86 %s: the function's source path is required", GeneratorKind)
	}
	g := &Generator{}
	if text, ok := base[source]; ok && gate.HeaderState(text) == "MATCH" {
		g.why = "the source already has a MATCH header"
		return g, nil // already matched: a reader source would only reopen a closed question
	}
	size, ok := Extent(gapCode)
	if !ok {
		g.why = "the code in the gap has no straight-line end"
		return g, nil
	}
	kind, cands, ok := For(gapCode[:size], address, img, sets)
	if !ok {
		g.why = "no reader takes it: " + kind // For gives the wrapper reader's reason in place of a kind
		return g, nil
	}
	for _, c := range cands {
		if len(c.Symbols) > 0 || len(c.Extra) > 0 {
			continue
		}
		g.candidates = append(g.candidates, engine.Candidate{
			Name:  fmt.Sprintf("%s:%s:%s:%s", GeneratorKind, kind, c.Form, c.Flags),
			Kind:  GeneratorKind,
			Files: map[string][]byte{source: []byte(c.Render(address, size))},
		})
	}
	if len(g.candidates) == 0 {
		g.why = fmt.Sprintf("a %s reader takes it, but its sources need symbols or more functions (the rounds command's)", kind)
	}
	return g, nil
}

// Why says in a few words why the generator has no candidates, such as "no reader takes it: a second call"; it is empty
// when there are candidates.
func (g *Generator) Why() string { return g.why }

// Kind implements engine.Generator.
func (g *Generator) Kind() string { return GeneratorKind }

// Generate returns the candidates whose position in the fixed order satisfies position % shardCount == shardIndex. The
// base hash is not used. Every call returns fresh copies, so a caller may change what it gets.
func (g *Generator) Generate(_ string, shardIndex, shardCount int) ([]engine.Candidate, error) {
	if shardCount <= 0 {
		return nil, fmt.Errorf("x86 %s: shardCount must be positive, got %d", GeneratorKind, shardCount)
	}
	if shardIndex < 0 || shardIndex >= shardCount {
		return nil, fmt.Errorf("x86 %s: shardIndex %d out of range [0,%d)", GeneratorKind, shardIndex, shardCount)
	}
	var out []engine.Candidate
	for pos, c := range g.candidates {
		if pos%shardCount != shardIndex {
			continue
		}
		files := make(map[string][]byte, len(c.Files))
		for path, data := range c.Files {
			files[path] = append([]byte(nil), data...)
		}
		out = append(out, engine.Candidate{Name: c.Name, Kind: c.Kind, Files: files})
	}
	return out, nil
}
