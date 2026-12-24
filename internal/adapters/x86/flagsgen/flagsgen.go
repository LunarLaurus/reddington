// Package flagsgen is the "flags" generator of an x86 project: it proposes the same source compiled with other compiler
// switch sets. A candidate differs from the base in one line of one file: the flags= of the function's source header
// (for example "// 0x0044081d MATCH flags=-3 -O1"). That header is the project's record of the function's switch set, so a
// candidate that matches is, unchanged, the durable result. The gate reads the header with --flags-from-header; whether a
// set reproduces the function is decided by the gate and nothing else.
package flagsgen

import (
	"fmt"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/engine"
)

// Kind is the generator kind a project lists in [work].generators.
const Kind = "flags"

// SetsVersion is the version of the rule that picks the switch sets. The sets are no longer a fixed list: they are the
// project's matched sets, most used first, then the family's default sets (version 2; version 1 was six fixed Borland sets).
// Changing the rule or the order it gives is a version change.
const SetsVersion = "2"

// Target says which compiler's rules the switch sets are checked against, as the gate decides them: a runnable profile named
// by --compiler, else the default profile of the object format (--obj-format; empty means "omf").
type Target struct {
	// Compiler is the id of a runnable compiler profile, or empty.
	Compiler string
	// ObjFormat is "omf" or "coff"; used when Compiler is empty.
	ObjFormat string
}

// TargetFor chooses the Target of a config's compiler_id. An empty id is the gate's default (omf). A runnable profile is named
// to the gate as --compiler names it. Any other known profile, and a name that begins with a family's own, go by the object
// format of their profile (the family's default compiler decides the allow list). A compiler the gate has no family for has
// no switch rules, and is an error.
func TargetFor(compilerID string) (Target, error) {
	if compilerID == "" {
		return Target{ObjFormat: "omf"}, nil
	}
	profile, exact, ok := family.ForCompilerID(compilerID)
	if !ok || !gate.HasFamily(profile.Family) {
		return Target{}, fmt.Errorf("x86 %s: compiler %q is not of a family with switch rules", Kind, compilerID)
	}
	if exact && profile.Runnable {
		return Target{Compiler: profile.ID}, nil
	}
	if profile.ObjFormat == "" {
		return Target{}, fmt.Errorf("x86 %s: compiler %q has no known object format", Kind, compilerID)
	}
	return Target{ObjFormat: profile.ObjFormat}, nil
}

// headerFlags reads a source header's switch set under the target's rules.
func (t Target) headerFlags(text []byte) (string, bool, error) {
	if t.Compiler != "" {
		return gate.HeaderFlagsFor(text, t.Compiler, "")
	}
	return gate.HeaderFlags(text, t.ObjFormat)
}

// check refuses a switch set the target's allow list does not hold.
func (t Target) check(set []string) error {
	return gate.CheckSwitchesFor(t.Compiler, t.ObjFormat, set)
}

// Generator yields the switch-set candidates of one function.
type Generator struct {
	source     string
	candidates []engine.Candidate
}

// New builds the generator for the function whose source is at the path source in the base tree, over the switch sets sets, in
// that order (the order defines the shard positions). A set is normalised to single spaces, and a repeat is dropped. The
// switch set the source header already declares is left out, and a source whose header says MATCH gets no candidates at
// all, since proposing it would only repeat the base. A header that breaks the gate's rules (a second flags=, a switch
// outside the allow list) is an error. Every set is checked against the allow list of target here, so the generator can
// never propose a set the gate would refuse; no sets at all is an error.
func New(base map[string][]byte, source string, sets []string, target Target) (*Generator, error) {
	if source == "" {
		return nil, fmt.Errorf("x86 %s: the function's source path is required", Kind)
	}
	text, ok := base[source]
	if !ok {
		return nil, fmt.Errorf("x86 %s: source %q is not in the base tree", Kind, source)
	}
	switchSets := make([]string, 0, len(sets))
	seen := map[string]bool{}
	for _, raw := range sets {
		fields := strings.Fields(raw)
		set := strings.Join(fields, " ")
		if set == "" || seen[set] {
			continue
		}
		if err := target.check(fields); err != nil {
			return nil, fmt.Errorf("x86 %s: set %q: %w", Kind, set, err)
		}
		seen[set] = true
		switchSets = append(switchSets, set)
	}
	if len(switchSets) == 0 {
		return nil, fmt.Errorf("x86 %s: no switch sets to try", Kind)
	}
	current, _, err := target.headerFlags(text)
	if err != nil {
		return nil, fmt.Errorf("x86 %s: %s: %w", Kind, source, err)
	}
	g := &Generator{source: source}
	if gate.HeaderState(text) == "MATCH" {
		return g, nil // already matched: another switch set would only reopen a closed question
	}
	for _, set := range switchSets {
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
