// Package flagsgen is the "flags" generator of an x86 project: it proposes the same source compiled with other compiler
// switch sets. A candidate differs from the base in one line of one file: the flags= of the function's source header
// (for example "// 0x0044081d MATCH flags=-3 -O1"). That header is the project's record of the function's switch set, so a
// candidate that matches is, unchanged, the durable result. The gate reads the header with --flags-from-header; whether a
// set reproduces the function is decided by the gate and nothing else.
package flagsgen

import (
	"fmt"
	"strings"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/engine"
)

// Kind is the generator kind a project lists in [work].generators.
const Kind = "flags"

// switchSets are the measured sets, in the fixed order that defines shard positions. Changing the list or its order is a
// version change.
var switchSets = []string{
	"-3",
	"-3 -r-",
	"-3 -O1",
	"-3 -O1 -r-",
	"-3 -O2",
	"-3 -O2 -r-",
}

// Generator yields the switch-set candidates of one function.
type Generator struct {
	source     string
	candidates []engine.Candidate
}

// New builds the generator for the function whose source is at the path source in the base tree. The switch set the
// source header already declares is left out, and a source whose header says MATCH gets no candidates at all, since proposing it would only repeat the base. A header that breaks the
// gate's rules (a second flags=, a switch outside the allow list) is an error. Every set is checked against the gate's
// allow list here, so the generator can never propose a set the gate would refuse.
func New(base map[string][]byte, source string) (*Generator, error) {
	if source == "" {
		return nil, fmt.Errorf("x86 %s: the function's source path is required", Kind)
	}
	text, ok := base[source]
	if !ok {
		return nil, fmt.Errorf("x86 %s: source %q is not in the base tree", Kind, source)
	}
	current, _, err := gate.HeaderFlags(text, "omf")
	if err != nil {
		return nil, fmt.Errorf("x86 %s: %s: %w", Kind, source, err)
	}
	g := &Generator{source: source}
	if gate.HeaderState(text) == "MATCH" {
		return g, nil // already matched: another switch set would only reopen a closed question
	}
	for _, set := range switchSets {
		if err := gate.CheckSwitches("omf", strings.Fields(set)); err != nil {
			return nil, fmt.Errorf("x86 %s: set %q: %w", Kind, set, err)
		}
		if set == current {
			continue
		}
		g.candidates = append(g.candidates, engine.Candidate{
			Name: Kind + ":" + set, Kind: Kind, Files: map[string][]byte{source: withFlags(text, set)},
		})
	}
	return g, nil
}

// withFlags returns text with the header's switch set replaced by set. If the header has a flags= it is rewritten to the
// end of its line; otherwise " flags=SET" is added to the end of the first header line; a file with no header comment gets
// a one-line header. Line endings and every other byte are kept.
func withFlags(text []byte, set string) []byte {
	lines := strings.SplitAfter(string(text), "\n")
	newline := "\n"
	if strings.Contains(string(text), "\r\n") {
		newline = "\r\n"
	}
	first := -1 // the first header line
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if first < 0 && trimmed == "" {
			continue
		}
		if !strings.HasPrefix(trimmed, "//") {
			break
		}
		if first < 0 {
			first = i
		}
		if at := flagsIndex(line); at >= 0 {
			body := strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
			tail := body[at+len("flags="):]
			tail = tail[gate.FlagsValueEnd(tail):]
			if tail != "" {
				tail = " " + strings.TrimLeft(tail, " \t")
			}
			lines[i] = line[:at] + "flags=" + set + tail + lineEnding(line)
			return []byte(strings.Join(lines, ""))
		}
	}
	if first < 0 {
		return []byte("// flags=" + set + newline + string(text))
	}
	line := lines[first]
	lines[first] = strings.TrimRight(strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r"), " \t") +
		" flags=" + set + lineEnding(line)
	return []byte(strings.Join(lines, ""))
}

// flagsIndex finds a flags= token that starts a word, or -1.
func flagsIndex(line string) int {
	for from := 0; ; {
		at := strings.Index(line[from:], "flags=")
		if at < 0 {
			return -1
		}
		at += from
		if at == 0 || !isWordByte(line[at-1]) {
			return at
		}
		from = at + 1
	}
}

func isWordByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}

// lineEnding returns the line break at the end of line ("\n", "\r\n" or "").
func lineEnding(line string) string {
	switch {
	case strings.HasSuffix(line, "\r\n"):
		return "\r\n"
	case strings.HasSuffix(line, "\n"):
		return "\n"
	}
	return ""
}

// Kind implements engine.Generator.
func (g *Generator) Kind() string { return Kind }

// Generate returns the candidates whose position in the fixed order satisfies position % shardCount == shardIndex. The
// base hash is not used: the order depends only on the list of sets and the source header. Every call returns fresh
// copies, so a caller may change what it gets.
func (g *Generator) Generate(_ string, shardIndex, shardCount int) ([]engine.Candidate, error) {
	if shardCount <= 0 {
		return nil, fmt.Errorf("x86 %s: shardCount must be positive, got %d", Kind, shardCount)
	}
	if shardIndex < 0 || shardIndex >= shardCount {
		return nil, fmt.Errorf("x86 %s: shardIndex %d out of range [0,%d)", Kind, shardIndex, shardCount)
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
