package permute

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"reddington/internal/engine"
)

// Generator produces deterministic, meaning-preserving C rewrites for one
// base tree. It is a candidate producer only; it never builds or verifies.
type Generator struct {
	kind     string
	rewrites []rewrite
	files    map[string][]byte
}

// NewPermute builds a permute generator over a snapshot of base. The map and
// its byte slices are copied so later caller mutations cannot change results.
func NewPermute(base map[string][]byte) *Generator {
	files := make(map[string][]byte, len(base))
	for path, data := range base {
		files[path] = append([]byte(nil), data...)
	}
	return &Generator{kind: "permute", rewrites: permuteRewrites, files: files}
}

// Kind implements engine.Generator.
func (g *Generator) Kind() string {
	if g.kind == "" {
		return "permute"
	}
	return g.kind
}

// Generate returns the positions of the stable candidate order where
// pos%shardCount == shardIndex. It fails closed on invalid shards.
func (g *Generator) Generate(baseHash string, shardIndex, shardCount int) ([]engine.Candidate, error) {
	if err := checkShard(g.Kind(), shardIndex, shardCount); err != nil {
		return nil, err
	}
	ordered := g.all(baseHash)
	out := make([]engine.Candidate, 0, len(ordered)/shardCount+1)
	for pos, c := range ordered {
		if pos%shardCount == shardIndex {
			out = append(out, c)
		}
	}
	return out, nil
}

func checkShard(kind string, shardIndex, shardCount int) error {
	if shardCount <= 0 {
		return fmt.Errorf("permute %s: shardCount must be positive, got %d", kind, shardCount)
	}
	if shardIndex < 0 || shardIndex >= shardCount {
		return fmt.Errorf("permute %s: shardIndex %d out of range [0,%d)", kind, shardIndex, shardCount)
	}
	return nil
}

// all enumerates the full stable candidate list. It is unexported because
// callers must go through Generate so shard validation cannot be bypassed.
func (g *Generator) all(baseHash string) []engine.Candidate {
	tag := hashTag(baseHash)
	paths := make([]string, 0, len(g.files))
	for path := range g.files {
		paths = append(paths, path)
	}
	sort.Strings(paths)

	var out []engine.Candidate
	for _, path := range paths {
		content := g.files[path]
		if ContainsForbidden(content) != "" {
			continue // a file with asm/emulation constructs is never rewritten
		}
		lines := strings.Split(string(content), "\n")
		safe := sanitise(path)
		for _, rw := range g.rewrites {
			for i, e := range rw.text(lines) {
				source := strings.Join(applyEdit(lines, e), "\n")
				if ContainsForbidden([]byte(source)) != "" {
					continue // defence in depth: skip the candidate, never emit it
				}
				kind := g.Kind()
				out = append(out, engine.Candidate{
					Name:  fmt.Sprintf("%s-%s-%s-%s-%d", kind, tag, rw.name, safe, i),
					Kind:  kind,
					Files: map[string][]byte{path: []byte(source)},
				})
			}
		}
	}
	return out
}

func hashTag(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])[:8]
}

func sanitise(path string) string {
	var b strings.Builder
	for _, r := range path {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '.', r == '-':
			b.WriteRune(r)
		default:
			b.WriteRune('_')
		}
	}
	return b.String()
}

var _ engine.Generator = (*Generator)(nil)
