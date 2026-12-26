package permute

import "fmt"

// Solve generators are deterministic, meaning-preserving candidate producers
// that each search one code-generation axis. The axis, the chosen rewrites and
// the rejected candidates are specified in docs/GENERATORS.md; the rewrite
// order inside a profile is part of the shard contract and must never change
// without a version bump.
//
// The compile-and-compare gate decides whether a candidate is a real match.
// A kind is only allowlisted once its profile has an end-to-end proof in
// internal/e2e.

// permuteRewrites are the axes of permute, the general-purpose baseline. The order is part of the shard contract: never reorder
// it, here or in a solve kind.
var permuteRewrites = named("reorder-decls", "swap-commutative", "inc-form", "mirror-cmp", "swap-stmts", "compound", "hoist-temp")

// solveProfiles is the single source of truth for implemented solve kinds.
var solveProfiles = map[string][]rewrite{
	// Register pressure and evaluation order.
	"solve:regs": named("reorder-decls", "compound", "inc-form", "hoist-temp"),
	// Declared type visibility: make implicit assignment conversions explicit.
	"solve:types": named("explicit-cast"),
	// Addressing modes.
	"solve:addr": named("index-to-pointer"),
	// Read-only data layout.
	"solve:rodata": named("reorder-const"),
	// Literal spelling.
	"solve:literals": named("literal-base"),
	// Loop shapes.
	"solve:loops": named("while-to-for", "loop-increment"),
	// Struct access model.
	"solve:model": named("arrow-to-dot"),
	// Argument order: the parameters of a static function, with every call in the file.
	"solve:args": named("swap-params"),
}

// SolveKinds lists every implemented solve kind in stable order.
var SolveKinds = []string{
	"solve:regs",
	"solve:types",
	"solve:addr",
	"solve:rodata",
	"solve:literals",
	"solve:loops",
	"solve:model",
	"solve:args",
}

// NewGenerator builds the generator implementation for a declared kind. Kinds
// without a sound, implemented profile return an error so a config can never
// silently accept work that no producer can perform.
func NewGenerator(kind string, base map[string][]byte) (*Generator, error) {
	if kind == "permute" {
		return NewPermute(base), nil
	}
	profile, ok := solveProfiles[kind]
	if !ok {
		return nil, fmt.Errorf("permute: generator %q is not implemented", kind)
	}
	files := make(map[string][]byte, len(base))
	for path, data := range base {
		files[path] = append([]byte(nil), data...)
	}
	return &Generator{kind: kind, rewrites: profile, files: files}, nil
}
