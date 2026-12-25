// Package verify is the authoritative gate. A contributor's claim of a match,
// and any cached positive verdict, is worth nothing until a real build and the
// project's pinned verification command succeed in a clean scratch tree.
package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/treescope"
)

// Runner executes a project command in a scratch directory. Tests inject a
// fake; production uses CommandRunner.
type Runner interface {
	Run(dir, command string, env []string) (stdout, stderr string, err error)
}

// Cache stores verdicts. Only negative verdicts with a matching input hash may
// be reused; positive verdicts are always re-verified.
type Cache interface {
	Get(key string) (CacheEntry, bool)
	Put(key string, entry CacheEntry)
}

// CacheEntry is a cached verdict bound to the exact inputs it summarises.
type CacheEntry struct {
	InputHash string `json:"input_hash"`
	Accepted  bool   `json:"accepted"`
	Reason    string `json:"reason"`
}

// Input is everything that can change a verification outcome.
type Input struct {
	ProjectID        string
	ConfigHash       string
	JobKey           string
	RowKey           string
	BaseDir          string
	Patch            map[string][]byte
	VerifyCommand    string
	ToolchainDir     string
	ToolchainSHA256  string
	ContributorMatch bool

	// Function, Target, CompilerDir, Symbols, Functions, FunctionsSHA256 and Runner fill the {function}, {target},
	// {compiler_dir}, {symbols}, {symbols_sha256}, {functions}, {functions_sha256} and {runner} placeholders of VerifyCommand. They come
	// from the verifier's own typed data, never from a contributor. Functions is the function list, kept outside the
	// scratch tree the patch is written into, and FunctionsSHA256 is its digest from the coordinator's verified manifest.
	Function string
	// Source is the function's declared source path from the pinned function list. It is set for a func-bytes
	// verification (when Function is) and defines the scope of the tree the command sees, with src/ and include/.
	Source          string
	Target          string
	CompilerDir     string
	Symbols         string
	SymbolsSHA256   string
	Functions       string
	FunctionsSHA256 string
	Runner          string
	// TargetSHA256 lists the SHA-256 digests the config's [target] section accepts. When Target and this list are both
	// set, Verify refuses a target file that hashes to none of them, before it runs anything.
	TargetSHA256 []string
}

// Verdict is the result of the authoritative gate.
type Verdict struct {
	Accepted       bool   `json:"accepted"`
	Reason         string `json:"reason"`
	VerifiedAtUnix int64  `json:"verified_at_unix"`
}

// CommandRunner runs a command without a shell, so config values cannot inject
// shell metacharacters. Arguments are whitespace-separated.
type CommandRunner struct{}

func (CommandRunner) Run(dir, command string, env []string) (string, string, error) {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return "", "", errors.New("empty command")
	}
	cmd := exec.CommandContext(context.Background(), fields[0], fields[1:]...) //nolint:gosec // G204: the command is the project's pinned compiler command, split on whitespace and run without a shell
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	var stdout, stderr strings.Builder
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	return stdout.String(), stderr.String(), err
}

// HashDir hashes the full identity-bearing directory: every regular file's
// relative path and bytes. An empty result means the directory was absent.
func HashDir(root string) string {
	info, err := os.Stat(root) //nolint:gosec // G703: root is the toolchain directory the project config pins
	if err != nil || !info.IsDir() {
		return ""
	}
	type item struct {
		rel  string
		data []byte
	}
	var items []item
	err = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error { //nolint:gosec // G703: root is the toolchain directory the project config pins
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: path is a file found by walking the toolchain directory the config pins
		if err != nil {
			return err
		}
		items = append(items, item{rel: filepath.ToSlash(rel), data: data})
		return nil
	})
	if err != nil {
		return ""
	}
	sort.Slice(items, func(i, j int) bool { return items[i].rel < items[j].rel })
	h := sha256.New()
	for _, it := range items {
		_, _ = io.WriteString(h, it.rel)
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(it.data)
		_, _ = h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CacheKey identifies one result row within one project generation.
func CacheKey(in Input) string {
	return strings.Join([]string{in.ProjectID, in.ConfigHash, in.JobKey, in.RowKey}, "|")
}

// InputHash binds a verdict to the exact source patch and toolchain it used.
func InputHash(in Input) string {
	h := sha256.New()
	parts := []string{"v1", in.ProjectID, in.ConfigHash, in.JobKey, in.RowKey, in.ToolchainSHA256}
	for _, p := range parts {
		_, _ = io.WriteString(h, p)
		_, _ = h.Write([]byte{0})
	}
	keys := make([]string, 0, len(in.Patch))
	for k := range in.Patch {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		_, _ = io.WriteString(h, filepath.ToSlash(k))
		_, _ = h.Write([]byte{0})
		_, _ = h.Write(in.Patch[k])
		_, _ = h.Write([]byte{0})
	}
	// The placeholder fields change what the command does, so they are part of the hash. They are written only
	// when set, so an input without them hashes exactly as it did before they existed.
	for _, extra := range []struct{ label, value string }{
		{"function", in.Function}, {"source", in.Source}, {"target", in.Target}, {"compiler_dir", in.CompilerDir}, {"symbols", in.Symbols}, {"symbols_sha256", in.SymbolsSHA256},
		{"functions", in.Functions}, {"functions_sha256", in.FunctionsSHA256}, {"runner", in.Runner},
		{"target_sha256", strings.Join(in.TargetSHA256, ",")},
	} {
		if extra.value != "" {
			_, _ = io.WriteString(h, extra.label+"="+extra.value)
			_, _ = h.Write([]byte{0})
		}
	}
	return hex.EncodeToString(h.Sum(nil))
}

// Verifier performs the authoritative check.
type Verifier struct {
	runner Runner
	cache  Cache
	now    func() int64
}

// New builds a verifier. A nil runner is rejected at verification time.
func New(runner Runner, cache Cache) *Verifier {
	return &Verifier{runner: runner, cache: cache, now: time.Now().Unix}
}

// Verify returns an accepted verdict only after the pinned verification
// command succeeds in a clean scratch tree with the pinned toolchain.
func (v *Verifier) Verify(in Input) (Verdict, error) {
	if err := validate(in); err != nil {
		return Verdict{Accepted: false, Reason: err.Error()}, err
	}
	command, err := ExpandCommand(in.VerifyCommand, in.placeholders())
	if err != nil {
		return Verdict{Accepted: false, Reason: err.Error()}, err
	}
	if err := checkTargetPin(in); err != nil {
		return Verdict{Accepted: false, Reason: err.Error()}, err
	}
	ih := InputHash(in)
	ck := CacheKey(in)
	if v.cache != nil {
		if entry, ok := v.cache.Get(ck); ok && entry.InputHash == ih && !entry.Accepted {
			return Verdict{Accepted: false, Reason: entry.Reason}, nil
		}
	}
	if v.runner == nil {
		return Verdict{Accepted: false, Reason: "no runner"}, errors.New("verify: no runner")
	}
	if got := HashDir(in.ToolchainDir); got == "" || got != in.ToolchainSHA256 {
		return Verdict{Accepted: false, Reason: "toolchain hash mismatch"}, errors.New("verify: toolchain hash mismatch")
	}
	if in.Function != "" {
		if err := checkFuncBytes(in); err != nil {
			return Verdict{Accepted: false, Reason: err.Error()}, err
		}
	}
	scratch, err := os.MkdirTemp("", "reddington-verify-")
	if err != nil {
		return Verdict{Accepted: false, Reason: "scratch unavailable"}, err
	}
	defer func() { _ = os.RemoveAll(scratch) }()
	if in.Function != "" {
		// A func-bytes job sees the function's scope of the tree, never the whole checkout.
		err = treescope.Copy(in.BaseDir, scratch, in.Source)
	} else {
		err = copyTree(in.BaseDir, scratch)
	}
	if err != nil {
		return Verdict{Accepted: false, Reason: "scratch copy failed"}, err
	}
	for rel, data := range in.Patch {
		target := filepath.Join(scratch, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(target), 0o750); err != nil {
			return Verdict{Accepted: false, Reason: "patch write failed"}, err
		}
		if err := os.WriteFile(target, data, 0o600); err != nil {
			return Verdict{Accepted: false, Reason: "patch write failed"}, err
		}
	}
	_, stderr, runErr := v.runner.Run(scratch, command, nil)
	if runErr != nil {
		reason := fmt.Sprintf("verification failed: %v", runErr)
		if strings.TrimSpace(stderr) != "" {
			reason += ": " + strings.TrimSpace(stderr)
		}
		verdict := Verdict{Accepted: false, Reason: reason}
		if v.cache != nil {
			v.cache.Put(ck, CacheEntry{InputHash: ih, Accepted: false, Reason: reason})
		}
		return verdict, nil
	}
	verdict := Verdict{Accepted: true, Reason: "real build verified", VerifiedAtUnix: v.now()}
	if v.cache != nil {
		v.cache.Put(ck, CacheEntry{InputHash: ih, Accepted: true, Reason: verdict.Reason})
	}
	return verdict, nil
}

// checkFuncBytes refuses a func-bytes input whose patch is out of bounds, before anything is copied or run: a patch may
// touch only the function's scope, and may not re-claim a function whose source header already says MATCH by sending that
// source back unchanged or with only its header changed.
func checkFuncBytes(in Input) error {
	if in.Source == "" {
		return errors.New("verify: a func-bytes verification needs the function's declared source")
	}
	if err := treescope.CheckPatch(in.Patch, in.Source); err != nil {
		return fmt.Errorf("verify: %w", err)
	}
	base, err := os.ReadFile(filepath.Join(in.BaseDir, filepath.FromSlash(in.Source))) //nolint:gosec // G304: Source was checked by treescope.CheckPatch and lies inside the verifier's own base tree
	if err != nil {
		return nil // no base source: a new file cannot be a repeat
	}
	if gate.HeaderState(base) != "MATCH" {
		return nil
	}
	effective, patched := in.Patch[in.Source]
	if !patched || bytes.Equal(effective, base) {
		return fmt.Errorf("verify: %s is already MATCH in the base tree and the patch leaves its source unchanged, so there is nothing new to verify", in.Source)
	}
	if bytes.Equal(gate.BodyAfterHeader(effective), gate.BodyAfterHeader(base)) {
		return fmt.Errorf("verify: %s is already MATCH in the base tree and the patch changes only its header, so there is nothing new to verify", in.Source)
	}
	return nil
}

func validate(in Input) error {
	var problems []string
	if in.ProjectID == "" {
		problems = append(problems, "project id required")
	}
	if in.ConfigHash == "" {
		problems = append(problems, "config hash required")
	}
	if in.JobKey == "" {
		problems = append(problems, "job key required")
	}
	if strings.TrimSpace(in.VerifyCommand) == "" {
		problems = append(problems, "verify command required")
	}
	if len(in.Patch) == 0 {
		problems = append(problems, "patch required")
	}
	if in.BaseDir == "" {
		problems = append(problems, "base tree required")
	}
	if in.ToolchainDir == "" {
		problems = append(problems, "toolchain dir required")
	}
	if len(in.ToolchainSHA256) != 64 {
		problems = append(problems, "toolchain hash must be sha256")
	}
	for rel := range in.Patch {
		if rel == "" || rel == "." || rel == ".." || filepath.IsAbs(rel) || strings.Contains(rel, ".."+string(filepath.Separator)) {
			problems = append(problems, "unsafe patch path: "+rel)
		}
	}
	if len(problems) > 0 {
		return errors.New(strings.Join(problems, "; "))
	}
	return nil
}

func copyTree(src, dst string) error {
	info, err := os.Stat(src)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("base tree %q is not a directory", src)
	}
	return filepath.WalkDir(src, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(src, path)
		if err != nil {
			return err
		}
		target := filepath.Join(dst, rel)
		if d.IsDir() {
			return os.MkdirAll(target, 0o750)
		}
		if !d.Type().IsRegular() {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: path is a file found by walking the directory being copied
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o600) //nolint:gosec // G703: target is built from a relative path found by walking the directory being copied
	})
}
