package worker

import (
	"errors"
	"fmt"

	"reddington/internal/adapters/bh"
	"reddington/internal/adapters/x86/flagsgen"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/config"
	"reddington/internal/engine"
)

// AuthorGenerator is the kind of the generator whose single candidate is a source file an agent wrote.
const AuthorGenerator = "author"

// newGenerator builds the generator of one kind over the contributor's tree. The "flags" and "author" generators work on one
// function: they read its source path from the pinned function list (its SHA-256 is checked first). Every other kind comes
// from the Body Harvest adapter.
func newGenerator(kind string, base map[string][]byte, cfg *config.Config, opts Options) (engine.Generator, error) {
	switch kind {
	case flagsgen.Kind, AuthorGenerator:
	default:
		gen, err := bh.NewGenerator(kind, base)
		if err != nil {
			return nil, err
		}
		return gen, nil
	}
	source, err := functionSource(kind, cfg, opts)
	if err != nil {
		return nil, err
	}
	if kind == AuthorGenerator {
		return newAuthorGenerator(base, source, opts.Function)
	}
	gen, err := flagsgen.New(base, source)
	if err != nil {
		return nil, fmt.Errorf("worker: flags generator: %w", err)
	}
	return gen, nil
}

// functionSource reads the source path of opts.Function from the pinned function list.
func functionSource(kind string, cfg *config.Config, opts Options) (string, error) {
	if opts.FunctionsFile == "" {
		return "", fmt.Errorf("worker: the %s generator needs the pinned function list (Options.FunctionsFile)", kind)
	}
	if opts.Function == "" {
		return "", fmt.Errorf("worker: the %s generator needs the function to work on", kind)
	}
	pin, err := functionsPin(cfg, opts)
	if err != nil {
		return "", fmt.Errorf("worker: %s generator: %w", kind, err)
	}
	list, err := gate.LoadFunctions(opts.FunctionsFile, pin)
	if err != nil {
		return "", fmt.Errorf("worker: %s generator: %w", kind, err)
	}
	fn, err := gate.FindFunction(list, opts.Function)
	if err != nil {
		return "", fmt.Errorf("worker: %s generator: %w", kind, err)
	}
	return fn.Source, nil
}

// authorGenerator offers one candidate: the file an agent wrote at the function's source path.
type authorGenerator struct {
	name   string
	source string
	text   []byte
}

func newAuthorGenerator(base map[string][]byte, source, function string) (*authorGenerator, error) {
	text, ok := base[source]
	if !ok {
		return nil, fmt.Errorf("worker: author generator: the agent's source %q is not in the tree", source)
	}
	return &authorGenerator{name: AuthorGenerator + ":" + function, source: source, text: append([]byte(nil), text...)}, nil
}

// Kind implements engine.Generator.
func (g *authorGenerator) Kind() string { return AuthorGenerator }

// Generate returns the one candidate in shard 0 (position 0 of the order) and nothing in any other shard.
func (g *authorGenerator) Generate(_ string, shardIndex, shardCount int) ([]engine.Candidate, error) {
	if shardCount <= 0 {
		return nil, errors.New("worker: author generator: shardCount must be positive")
	}
	if shardIndex < 0 || shardIndex >= shardCount {
		return nil, fmt.Errorf("worker: author generator: shardIndex %d out of range [0,%d)", shardIndex, shardCount)
	}
	if shardIndex != 0 {
		return nil, nil
	}
	return []engine.Candidate{{
		Name: g.name, Kind: AuthorGenerator, Files: map[string][]byte{g.source: append([]byte(nil), g.text...)},
	}}, nil
}

// functionsPin is the digest the config pins for the list the run uses: the open list's for an open run, else the matched list's.
func functionsPin(cfg *config.Config, opts Options) (string, error) {
	if !opts.OpenList {
		return cfg.Work.FunctionsSHA256, nil
	}
	if cfg.Work.OpenSHA256 == "" {
		return "", errors.New("the config pins no open list (work.open_sha256)")
	}
	return cfg.Work.OpenSHA256, nil
}
