package bh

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

// solveProfiles is the single source of truth for implemented solve kinds.
var solveProfiles = map[string][]rewrite{
	// Register pressure and evaluation order.
	"solve:regs": {
		{"reorder-decls", reorderDecls},
		{"compound", compound},
		{"inc-form", incForm},
		{"hoist-temp", hoistTemp},
	},
	// Declared type visibility: make implicit assignment conversions explicit.
	"solve:types": {
		{"explicit-cast", explicitCast},
	},
	// Addressing modes.
	"solve:addr": {
		{"index-to-pointer", indexToPointer},
	},
	// Read-only data layout.
	"solve:rodata": {
		{"reorder-const", reorderConst},
	},
	// Literal spelling.
	"solve:literals": {
		{"literal-base", literalBase},
	},
	// Loop shapes.
	"solve:loops": {
		{"while-to-for", whileToFor},
		{"loop-increment", loopIncrement},
	},
	// Struct access model.
	"solve:model": {
		{"arrow-to-dot", arrowToDot},
	},
	// Argument order: the parameters of a static function, with every call in the file.
	"solve:args": {
		{"swap-params", swapParams},
	},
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
		return nil, fmt.Errorf("bh: generator %q is not implemented", kind)
	}
	files := make(map[string][]byte, len(base))
	for path, data := range base {
		files[path] = append([]byte(nil), data...)
	}
	return &Generator{kind: kind, rewrites: profile, files: files}, nil
}
