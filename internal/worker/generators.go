package worker

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/flagsgen"
	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
	"reddington/internal/adapters/x86/seedgen"
	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/permute"
	"reddington/internal/protocol"
	"reddington/internal/scaffold"
)

// AuthorGenerator is the kind of the generator whose single candidate is a source file an agent wrote.
const AuthorGenerator = "author"

// errNoStartSets is what projectSwitchSets reports when the project has no matched switch set and the family has no start.
var errNoStartSets = errors.New("no switch sets to start from")

// flagsSetCount is the most switch sets the flags generator tries on one function: the six the generator once held as a
// fixed list, so the work per function never grows. A project that uses fewer sets in its matched functions tries fewer.
const flagsSetCount = 6

// seedsSetCount is the most switch sets the seeds generator tries: each set repeats every reader's source, so it is fewer.
const seedsSetCount = 3

// newGenerator builds the generator of one kind over the contributor's tree. Where the gate compares one function, every kind
// works on that function: its source path comes from the function list (whose SHA-256 is checked first against the manifest's).
// permute then lists the changes of that source alone, because a change of another file would pass the gate unseen. Where the
// gate compares a whole ROM, permute and the solve kinds list the changes of every file.
func newGenerator(kind string, base map[string][]byte, cfg *config.Config, opts Options) (engine.Generator, error) {
	switch kind {
	case flagsgen.Kind, AuthorGenerator:
	case seedgen.GeneratorKind:
		return newSeedsGenerator(base, cfg, opts)
	case permute.FunctionKind:
		if cfg.Build.MatchGate != config.MatchGateFuncBytes {
			return permute.NewGenerator(kind, base)
		}
		if n := maskedBytes(cfg.Build.VerifyCommand); n != "0" {
			return nil, fmt.Errorf("worker: %s generator: the project's gate lets %s bytes go uncompared, and a change that does "+
				"not keep the meaning must be judged by all of them: use --max-masked 0", kind, n)
		}
		source, err := functionSource(kind, cfg, opts)
		if err != nil {
			return nil, err
		}
		gen, err := permute.NewFunction(base, source)
		if err != nil {
			return nil, fmt.Errorf("worker: %s generator: %w", kind, err)
		}
		return gen, nil
	default:
		gen, err := permute.NewGenerator(kind, base)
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
	// With no compiler_id the gate runs its default compiler (omf, Borland), and so do the starting switches.
	start := cfg.Toolchain.CompilerID
	if start == "" {
		start = "borland"
	}
	var defaults []string
	if profile, _, ok := family.ForCompilerID(start); ok {
		defaults = scaffold.DefaultSets[profile.Family]
	}
	// A 16-bit Microsoft C header carries its own set, which the generator varies: the project's sets only start a header that
	// declares none, so a project with no matched set is not an error for it.
	profile, _, known := family.ForCompilerID(start)
	varied := known && profile.Family == "msc16"
	sets, err := projectSwitchSets(kind, cfg, opts, flagsSetCount, start, defaults)
	if err != nil && (!varied || !errors.Is(err, errNoStartSets)) {
		return nil, err
	}
	target, err := flagsgen.TargetFor(cfg.Toolchain.CompilerID)
	if err != nil {
		return nil, fmt.Errorf("worker: flags generator: %w", err)
	}
	var gen *flagsgen.Generator
	if varied {
		gen, err = flagsgen.NewVaried(base, source, sets, target)
	} else {
		gen, err = flagsgen.New(base, source, sets, target)
	}
	if err != nil {
		return nil, fmt.Errorf("worker: flags generator: %w", err)
	}
	return gen, nil
}

// maskedBytes is how many bytes that no name resolves the pinned gate command accepts in a match, as it is written there.
// A flag given twice takes its last value, as Go's flag package does.
func maskedBytes(command string) string {
	words := strings.Fields(command)
	found := "0" // the gate's own default
	for i, w := range words {
		flag := strings.TrimLeft(w, "-") // Go takes one dash or two
		if v, ok := strings.CutPrefix(flag, "max-masked="); ok {
			found = v
		} else if flag == "max-masked" && flag != w && i+1 < len(words) {
			found = words[i+1]
		}
	}
	return found
}

// functionSource reads the source path of opts.Function from the function list.
func functionSource(kind string, cfg *config.Config, opts Options) (string, error) {
	fn, err := functionEntry(kind, cfg, opts)
	if err != nil {
		return "", err
	}
	return fn.Source, nil
}

// functionEntry reads the entry of opts.Function from the function list (or open list), checked against the manifest.
func functionEntry(kind string, _ *config.Config, opts Options) (gate.Function, error) {
	if opts.FunctionsFile == "" {
		return gate.Function{}, fmt.Errorf("worker: the %s generator needs the function list (Options.FunctionsFile)", kind)
	}
	if opts.Function == "" {
		return gate.Function{}, fmt.Errorf("worker: the %s generator needs the function to work on", kind)
	}
	list, err := loadServedFunctions(opts, runList(opts), opts.FunctionsFile)
	if err != nil {
		return gate.Function{}, fmt.Errorf("worker: %s generator: %w", kind, err)
	}
	fn, err := gate.FindFunction(list, opts.Function)
	if err != nil {
		return gate.Function{}, fmt.Errorf("worker: %s generator: %w", kind, err)
	}
	if fn.Lease == gate.LeaseWithParent {
		return gate.Function{}, fmt.Errorf("worker: %s generator: %s is matched with its parent function %s and is not leased alone",
			kind, fn.Name, fn.Parent)
	}
	return fn, nil
}

// newSeedsGenerator builds the seeds generator for one open function: the readers' source files for the code in its gap,
// read from the target, once per switch set of the project's matched list.
func newSeedsGenerator(base map[string][]byte, cfg *config.Config, opts Options) (engine.Generator, error) {
	if !opts.OpenList {
		return nil, errors.New("worker: the seeds generator works on open functions: run it with --open and the open list")
	}
	if opts.Target == "" {
		return nil, errors.New("worker: the seeds generator reads the function's code from the target: give --target")
	}
	fn, err := functionEntry(seedgen.GeneratorKind, cfg, opts)
	if err != nil {
		return nil, err
	}
	if fn.Gap < 1 {
		return nil, fmt.Errorf("worker: seeds generator: %s has no gap in the open list", fn.Name)
	}
	raw, err := os.ReadFile(opts.Target)
	if err != nil {
		return nil, fmt.Errorf("worker: seeds generator: read the target: %w", err)
	}
	img, err := pe.Parse(raw)
	if err != nil {
		if _, neErr := ne.Parse(raw); neErr == nil {
			return nil, errors.New("worker: seeds generator: the target is a 16-bit program; the seeds readers write 32-bit " +
				"source and read only 32-bit programs: use the flags or author generator")
		}
		return nil, fmt.Errorf("worker: seeds generator: the target: %w", err)
	}
	code, err := img.ReadAt(fn.Address, fn.Gap)
	if err != nil {
		return nil, fmt.Errorf("worker: seeds generator: read %s from the target: %w", fn.Name, err)
	}
	sets, err := projectSwitchSets(seedgen.GeneratorKind, cfg, opts, seedsSetCount, cfg.Toolchain.CompilerID, nil)
	if err != nil {
		return nil, err
	}
	var known map[string]uint32
	if opts.SymbolsFile != "" {
		// The project's symbol map: a candidate that needs a name no address spells is kept only when it holds it.
		if _, err := readServed(opts, protocol.ListSymbols, opts.SymbolsFile); err != nil {
			return nil, fmt.Errorf("worker: seeds generator: %w", err)
		}
		if known, err = gate.LoadSymbols(opts.SymbolsFile, opts.served.Symbols); err != nil {
			return nil, fmt.Errorf("worker: seeds generator: %w", err)
		}
	}
	gen, err := seedgen.NewGeneratorWithSymbols(base, fn.Source, fn.Address, code, img, sets, known)
	if err != nil {
		return nil, fmt.Errorf("worker: seeds generator: %w", err)
	}
	return gen, nil
}

// matchedFunctions reads the project's matched list for the generator of the given kind. A run on an open function reads it
// from the config's work.functions, a file beside the config (as host-staged lists are, outside the tree a func-bytes job
// sees), checked against the manifest's digest of the function list; nothing listed gives an empty list. A run on a matched
// function already holds that list as opts.FunctionsFile, checked against the same digest.
func matchedFunctions(kind string, cfg *config.Config, opts Options) ([]gate.Function, error) {
	if !opts.OpenList {
		fns, err := loadServedFunctions(opts, protocol.ListFunctions, opts.FunctionsFile)
		if err != nil {
			return nil, fmt.Errorf("worker: %s generator: %w", kind, err)
		}
		return fns, nil
	}
	if cfg.Work.Functions == "" {
		return nil, nil
	}
	path, err := matchedListPath(kind, cfg.Work.Functions, opts)
	if err != nil {
		return nil, err
	}
	raw, err := readServed(opts, protocol.ListFunctions, path)
	if err != nil {
		return nil, fmt.Errorf("worker: %s generator: the matched list: %w", kind, err)
	}
	if strings.TrimSpace(string(raw)) == "" {
		return nil, nil
	}
	fns, err := gate.ParseFunctions(raw)
	if err != nil {
		return nil, fmt.Errorf("worker: %s generator: %s: %w", kind, cfg.Work.Functions, err)
	}
	return fns, nil
}

// projectSwitchSets are the switch sets a generator tries: the n the project's matched functions use most, most used first
// and ties in text order, so every worker shards the same order. Then come the defaults the caller gives (the family's) that
// the list does not already hold, up to n in all, so a function whose switches the project has not used yet can still be
// found. With nothing matched they are the defaults; with no defaults either, the starting switches of the compiler's family.
func projectSwitchSets(kind string, cfg *config.Config, opts Options, n int, compilerID string, defaults []string) ([]string, error) {
	matched, err := matchedFunctions(kind, cfg, opts)
	if err != nil {
		return nil, err
	}
	// An entry without switches says nothing about the project's switch sets: an empty set would write "flags= ".
	withFlags := make([]gate.Function, 0, len(matched))
	for _, f := range matched {
		if strings.TrimSpace(f.Flags) != "" {
			withFlags = append(withFlags, f)
		}
	}
	sets := seedgen.CommonFlags(withFlags, n)
	seen := make(map[string]bool, n)
	for i, s := range sets {
		sets[i] = strings.Join(strings.Fields(s), " ")
		seen[sets[i]] = true
	}
	for _, d := range defaults {
		if d = strings.Join(strings.Fields(d), " "); len(sets) < n && d != "" && !seen[d] {
			seen[d] = true
			sets = append(sets, d)
		}
	}
	if len(sets) > 0 {
		return sets, nil
	}
	if start := startingFlags(compilerID); start != "" {
		return []string{start}, nil
	}
	return nil, fmt.Errorf("worker: %s generator: no matched function has switches yet and compiler %q is not of a family "+
		"with starting switches: %w", kind, compilerID, errNoStartSets)
}

// matchedListPath finds the matched list the config names: as given when absolute, else beside the config (a host-staged
// list), else in the checkout's .reddington/ (where the worker container's lists are: docker/worker-x86/checkout.sh checks
// them out at the served base while the config is the host's /data/config.toml). The caller checks its digest wherever it
// was found.
func matchedListPath(kind, name string, opts Options) (string, error) {
	if filepath.IsAbs(name) {
		return name, nil
	}
	tried := []string{filepath.Join(filepath.Dir(opts.ConfigPath), name)}
	if opts.TreeDir != "" {
		tried = append(tried, filepath.Join(opts.TreeDir, ".reddington", name))
	}
	for _, p := range tried {
		if info, err := os.Stat(p); err == nil && !info.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("worker: %s generator: the matched list (work.functions = %q) is in none of %s", kind, name,
		strings.Join(tried, ", "))
}

// startingFlags are the starting switches of the family of a config's compiler_id. The id is a profile id
// ("borland-4.52") or a name that begins with the family's ("borland-cpp-4.5", "msvc-6.0"); "" when neither.
func startingFlags(compilerID string) string {
	profile, _, ok := family.ForCompilerID(compilerID)
	if !ok {
		return ""
	}
	return scaffold.DefaultFlags[profile.Family]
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

// runList is the list opts.FunctionsFile is: the open list for an open run, else the matched function list.
func runList(opts Options) protocol.List {
	if opts.OpenList {
		return protocol.ListOpen
	}
	return protocol.ListFunctions
}

// readServed reads a list the run uses and refuses it unless its SHA-256 is the one the manifest serves for it.
func readServed(opts Options, l protocol.List, file string) ([]byte, error) {
	raw, err := os.ReadFile(file) //nolint:gosec // G304: the operator names the list; its digest is checked before any use
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	if err := opts.served.CheckList(l, file, raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// loadServedFunctions reads a function list (or open list), checks it against the manifest and parses it.
func loadServedFunctions(opts Options, l protocol.List, file string) ([]gate.Function, error) {
	raw, err := readServed(opts, l, file)
	if err != nil {
		return nil, fmt.Errorf("function list: %w", err)
	}
	return gate.ParseFunctions(raw)
}
