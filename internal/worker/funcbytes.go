package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/protocol"
	"reddington/internal/shard"
	"reddington/internal/verify"
)

// CommandRunner runs one command in a directory and reports its exit code and combined output. An error means the
// command could not be run at all; a non-zero exit code is not an error.
type CommandRunner interface {
	Run(ctx context.Context, dir string, argv []string) (exit int, output string, err error)
}

// The exit codes of the pinned func-bytes gate command (reddington-x86gate).
const (
	exitSame      = 0 // the candidate reproduces the function
	exitDifferent = 1 // it compiles but the bytes differ
	exitRefused   = 2 // it did not compile, or the source was refused
	exitBadInput  = 3 // the arguments or files were unusable: not a verdict on the candidate
)

// FuncBytesScorer judges a candidate with the project's pinned func-bytes command, the same command the trusted
// verifier runs, so the worker and the verifier cannot disagree about what a match is. It never scores by text.
type FuncBytesScorer struct {
	// Command is the pinned command with {function}, {target}, {compiler_dir} and {symbols} placeholders.
	Command string
	// Values fills the placeholders. The paths must lie outside the scratch tree, which holds only the candidate.
	Values map[string]string
	// Runner runs the expanded command in the scratch tree.
	Runner CommandRunner
}

// Score writes base with the candidate's files laid over it into a fresh scratch directory, runs the gate command
// there, removes the directory, and maps the exit code: 0 is a match, 1 a scored non-match, 2 a build error. Exit 3, any
// other code and a runner failure are errors, never rows, so a broken setup cannot pass for a verdict.
func (s FuncBytesScorer) Score(ctx context.Context, key string, base map[string][]byte,
	c engine.Candidate) (engine.Outcome, error) {
	if s.Runner == nil {
		return engine.Outcome{}, errors.New("worker: func-bytes scorer has no runner")
	}
	for path := range c.Files {
		if err := checkTreePath(path); err != nil {
			return engine.Outcome{}, err
		}
	}
	expanded, err := verify.ExpandCommand(s.Command, s.Values)
	if err != nil {
		return engine.Outcome{}, err
	}
	argv := strings.Fields(expanded)
	if len(argv) == 0 {
		return engine.Outcome{}, errors.New("worker: func-bytes command is empty")
	}
	dir, err := os.MkdirTemp("", "reddington-score-")
	if err != nil {
		return engine.Outcome{}, fmt.Errorf("worker: make scratch tree: %w", err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	if err := writeTree(dir, base, c.Files); err != nil {
		return engine.Outcome{}, err
	}

	started := time.Now()
	exit, output, err := s.Runner.Run(ctx, dir, argv)
	if err != nil {
		return engine.Outcome{}, fmt.Errorf("worker: run gate command: %w", err)
	}
	out := engine.Outcome{Key: key, Name: c.Name, ElapsedMS: time.Since(started).Milliseconds()}
	switch exit {
	case exitSame:
		out.Outcome = "match"
	case exitDifferent:
		out.Outcome, out.Score = "scored", distanceScore(output)
	case exitRefused:
		out.Outcome, out.BuildError = "build_error", true
	case exitBadInput:
		return engine.Outcome{}, fmt.Errorf("worker: gate command rejected its arguments or files (exit 3)%s", gateDetail(output))
	default:
		return engine.Outcome{}, fmt.Errorf("worker: gate command returned unexpected exit code %d%s", exit, gateDetail(output))
	}
	return out, nil
}

// unknownDistance is the score of a scored non-match whose distance cannot be read from the gate's output. It is above the
// largest packed distance, so an unreadable candidate always ranks behind a readable one and can never pass for a near miss.
// Scores of this size need a 64-bit int, which every platform Reddington packages (windows, linux, darwin on amd64) has.
const unknownDistance = 1 << 62

// distanceMarker introduces the gate's structured distance on its DIFFERENT line.
const distanceMarker = "; DISTANCE "

// distanceScore grades a scored non-match from the distance tuple the gate printed on its first line, packed so the integers
// order the same way as the tuple. A match scores 0 and smaller is closer, as in bh.DiffScore. Only the first DIFFERENT line
// is read. A non-match is never scored 0, even if its tuple is all zero (a wrong call target, say), and a line with no
// readable distance scores unknownDistance rather than a guess.
func distanceScore(output string) int {
	for _, line := range strings.Split(output, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "DIFFERENT ") {
			continue // blank lines and anything the runner printed ahead of the verdict, such as Wine's own messages
		}
		_, tail, found := strings.Cut(line, distanceMarker)
		if !found {
			return unknownDistance
		}
		d, ok := gate.ParseDistance("DISTANCE " + strings.TrimSpace(tail))
		if !ok {
			return unknownDistance
		}
		return max(d.Packed(), 1)
	}
	return unknownDistance
}

// checkTarget refuses a target executable whose SHA-256 is not one the config's [target] section lists, so a run never
// scores candidates against some other file. A project with no pinned target hash is refused too: there is nothing to
// compare with.
func checkTarget(cfg *config.Config, path string) error {
	if cfg.Target == nil || len(cfg.Target.Hashes) == 0 {
		return errors.New("worker: the config pins no [target] sha256, so the target executable cannot be checked")
	}
	file, err := os.Open(path) //nolint:gosec // G304: the contributor names their own copy of the target
	if err != nil {
		return fmt.Errorf("worker: open the target executable: %w", err)
	}
	defer func() { _ = file.Close() }()
	h := sha256.New()
	if _, err := io.Copy(h, file); err != nil {
		return fmt.Errorf("worker: hash the target executable: %w", err)
	}
	sum := hex.EncodeToString(h.Sum(nil))
	for _, want := range cfg.Target.Hashes {
		if strings.EqualFold(want, sum) {
			return nil
		}
	}
	return fmt.Errorf("worker: the target executable has SHA-256 %s, which is not in the config's [target] sha256 list", sum)
}

const (
	// detailLines is how many lines of the gate's output an error carries.
	detailLines = 3
	// detailBytes caps the text an error carries.
	detailBytes = 400
)

// gateDetail turns the output of a failed gate command into a suffix for an error: the first few non-empty lines, with
// control characters replaced by spaces, joined on one line and cut to a cap. It is empty when there is no output.
func gateDetail(output string) string {
	var lines []string
	for _, line := range strings.Split(output, "\n") {
		line = strings.Join(strings.Fields(strings.Map(func(r rune) rune {
			if r < 0x20 || r == 0x7f {
				return ' '
			}
			return r
		}, line)), " ")
		if line == "" {
			continue
		}
		lines = append(lines, line)
		if len(lines) == detailLines {
			break
		}
	}
	if len(lines) == 0 {
		return ""
	}
	text := strings.Join(lines, " | ")
	if len(text) > detailBytes {
		text = strings.ToValidUTF8(text[:detailBytes], "") + "..."
	}
	return "; gate output: " + text
}

// checkTreePath accepts only a relative, forward-slash path that stays inside the tree.
func checkTreePath(path string) error {
	if path == "" || strings.ContainsAny(path, `\:`) || !fs.ValidPath(path) || path == "." {
		return fmt.Errorf("worker: candidate path %q is not a plain relative path inside the tree", path)
	}
	return nil
}

func writeTree(dir string, base, overlay map[string][]byte) error {
	for _, files := range []map[string][]byte{base, overlay} {
		for path, data := range files {
			if err := checkTreePath(path); err != nil {
				return err
			}
			target := filepath.Join(dir, filepath.FromSlash(path))
			if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
				return fmt.Errorf("worker: write scratch tree: %w", err)
			}
			if err := os.WriteFile(target, data, 0o600); err != nil {
				return fmt.Errorf("worker: write scratch tree: %w", err)
			}
		}
	}
	return nil
}

// Scorer judges one candidate. The default ROM path scores by text distance; the func-bytes path runs the pinned gate.
type Scorer interface {
	Score(ctx context.Context, key string, base map[string][]byte, c engine.Candidate) (engine.Outcome, error)
}

// scored is what scoreAll returns: one entry per candidate, the claimed match keys, and the candidates by key.
type scored struct {
	entries    []entry
	matchKeys  []string
	candidates map[string]engine.Candidate
}

// scoreAll runs every candidate through the scorer. A row is a match only when the scorer says so: nothing is
// promoted, so a shard with no real match claims none. A scorer error stops the run.
func scoreAll(ctx context.Context, scorer Scorer, salt string, base map[string][]byte, candidates []engine.Candidate,
	toolchainHash, compilerID string) (scored, error) {
	out := scored{candidates: make(map[string]engine.Candidate, len(candidates))}
	for _, candidate := range candidates {
		path := firstPath(candidate.Files)
		key := shard.CandidateKey(salt, candidate.Name, base, candidate.Files)
		if _, duplicate := out.candidates[key]; duplicate {
			return scored{}, fmt.Errorf("worker: duplicate candidate key %s", key)
		}
		outcome, err := scorer.Score(ctx, key, base, candidate)
		if err != nil {
			return scored{}, fmt.Errorf("worker: score %s: %w", candidate.Name, err)
		}
		row := protocol.ResultRow{
			Name: outcome.Name, Key: outcome.Key, Outcome: outcome.Outcome, Score: outcome.Score,
			Cached: outcome.Cached, Shape: outcome.Shape, BuildError: outcome.BuildError,
			Regression: outcome.Regression, ElapsedMS: outcome.ElapsedMS,
			ToolchainHash: toolchainHash, CompilerID: compilerID,
		}
		out.candidates[key] = candidate
		out.entries = append(out.entries, entry{row: row, candidate: candidate, base: base[path]})
		if row.Outcome == "match" {
			out.matchKeys = append(out.matchKeys, key)
		}
	}
	return out, nil
}

// defaultFuncBytesScorer builds the scorer a func-bytes project uses when the caller supplies none: the project's own
// pinned verify command, so the worker and the trusted verifier run the same thing, run by the exec runner.
func defaultFuncBytesScorer(cfg *config.Config, opts Options) (FuncBytesScorer, error) {
	if opts.Function == "" || opts.Target == "" || opts.CompilerDir == "" {
		return FuncBytesScorer{}, errors.New("worker: a func-bytes run needs the function, the target executable and the compiler directory")
	}
	if strings.TrimSpace(cfg.Build.VerifyCommand) == "" {
		return FuncBytesScorer{}, errors.New("worker: the config has no build.verify_command")
	}
	runner := cfg.Toolchain.Runner
	if runner == "" {
		runner = "native"
	}
	values := map[string]string{
		"function": opts.Function, "target": opts.Target, "compiler_dir": opts.CompilerDir,
		"functions": opts.FunctionsFile, "runner": runner,
	}
	// The digests the gate command checks the lists against are the coordinator's, from the manifest the run verified. A run
	// that gives a list never goes without its digest; a command that uses {functions_sha256} without a list fails to expand.
	// The files are checked here as well, so a command that takes no digest never scores a list that is not the served one.
	if opts.FunctionsFile != "" {
		if _, err := readServed(opts, runList(opts), opts.FunctionsFile); err != nil {
			return FuncBytesScorer{}, fmt.Errorf("worker: %w", err)
		}
		values["functions_sha256"] = opts.served.Digest(runList(opts))
	}
	if cfg.Work.Symbols != "" {
		if opts.SymbolsFile == "" {
			return FuncBytesScorer{}, errors.New("worker: the config names a symbol map (work.symbols) but no --symbols file was given")
		}
		if _, err := readServed(opts, protocol.ListSymbols, opts.SymbolsFile); err != nil {
			return FuncBytesScorer{}, fmt.Errorf("worker: %w", err)
		}
		values["symbols_sha256"] = opts.served.Symbols
	}
	if opts.SymbolsFile != "" {
		values["symbols"] = opts.SymbolsFile
	}
	return FuncBytesScorer{Command: cfg.Build.VerifyCommand, Values: values, Runner: ExecRunner{}}, nil
}

// NewFuncBytesScorer builds the scorer a func-bytes run uses: the project's pinned verify command run by the exec runner.
// The agent bridge uses it too, so a candidate is scored by exactly what the worker and the trusted verifier run. run is the
// run data of a manifest the caller verified: the list digests the command is given come from it.
func NewFuncBytesScorer(cfg *config.Config, opts Options, run protocol.RunData) (FuncBytesScorer, error) {
	opts.served = run
	return defaultFuncBytesScorer(cfg, opts)
}
