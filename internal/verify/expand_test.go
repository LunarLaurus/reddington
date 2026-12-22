package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type recordingRunner struct {
	commands []string
}

func (r *recordingRunner) Run(dir, command string, env []string) (string, string, error) {
	r.commands = append(r.commands, command)
	return "", "", nil
}

func TestExpandCommandFillsEveryPlaceholder(t *testing.T) {
	got, err := ExpandCommand(
		"reddington-x86gate --function {function} --target {target} --compiler-dir {compiler_dir} --symbols {symbols}",
		map[string]string{
			"function": "ww_0043c8a4", "target": "/data/target/WIDGET.EXE",
			"compiler_dir": "/data/compiler", "symbols": "/data/symbols.toml",
		})
	if err != nil {
		t.Fatalf("ExpandCommand: %v", err)
	}
	want := "reddington-x86gate --function ww_0043c8a4 --target /data/target/WIDGET.EXE " +
		"--compiler-dir /data/compiler --symbols /data/symbols.toml"
	if got != want {
		t.Fatalf("got  %q\nwant %q", got, want)
	}
}

func TestExpandCommandReplacesEveryOccurrence(t *testing.T) {
	got, err := ExpandCommand("a {function} b {function}", map[string]string{"function": "f1"})
	if err != nil || got != "a f1 b f1" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestExpandCommandLeavesOtherBracesAlone(t *testing.T) {
	got, err := ExpandCommand("make -j{n} QUIET=1", nil)
	if err != nil || got != "make -j{n} QUIET=1" {
		t.Fatalf("a build command with {n} must pass through untouched, got %q, %v", got, err)
	}
}

func TestExpandCommandNeedsAValueForEveryPlaceholderItUses(t *testing.T) {
	for name, values := range map[string]map[string]string{
		"missing": {},
		"empty":   {"function": ""},
		"nil":     nil,
	} {
		if _, err := ExpandCommand("gate --function {function}", values); err == nil ||
			!strings.Contains(err.Error(), "{function}") {
			t.Errorf("%s: expected an error naming {function}, got %v", name, err)
		}
	}
}

func TestExpandCommandNeedsNoValueForAnUnusedPlaceholder(t *testing.T) {
	got, err := ExpandCommand("gate --function {function}", map[string]string{"function": "f"})
	if err != nil || got != "gate --function f" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestExpandCommandRefusesValuesThatCouldSplitOrPoseAsASwitch(t *testing.T) {
	for _, bad := range []string{
		"two words", "tab\there", "line\nbreak", "nul\x00byte", "bell\x07", "-rf", "--target=/other",
		"{target}", "has{brace", "brace}",
	} {
		if _, err := ExpandCommand("gate --function {function}", map[string]string{"function": bad}); err == nil {
			t.Errorf("value %q should be refused", bad)
		}
	}
}

func TestExpandCommandDoesNotExpandInsideAValue(t *testing.T) {
	// A function value that names another placeholder must be refused, not expanded a second time.
	_, err := ExpandCommand("gate --function {function} --target {target}",
		map[string]string{"function": "{target}", "target": "/real"})
	if err == nil {
		t.Fatal("a value holding {target} was accepted")
	}
}

func TestVerifyExpandsPlaceholdersBeforeRunning(t *testing.T) {
	in := baseInput(t)
	in.VerifyCommand = "gate --function {function} --target {target}"
	in.Function, in.Source, in.Target = "ww_1", "src.c", "/t/WIDGET.EXE"
	runner := &recordingRunner{}
	v := New(runner, &memoryCache{entries: map[string]CacheEntry{}})
	verdict, err := v.Verify(in)
	if err != nil || !verdict.Accepted {
		t.Fatalf("Verify = %+v, %v", verdict, err)
	}
	if len(runner.commands) != 1 || runner.commands[0] != "gate --function ww_1 --target /t/WIDGET.EXE" {
		t.Fatalf("ran %q", runner.commands)
	}
}

func TestVerifyRefusesAnUnfilledPlaceholderWithoutRunningAnything(t *testing.T) {
	in := baseInput(t)
	in.VerifyCommand = "gate --function {function}"
	runner := &recordingRunner{}
	verdict, err := New(runner, nil).Verify(in)
	if err == nil || verdict.Accepted {
		t.Fatalf("Verify = %+v, %v; want a refusal", verdict, err)
	}
	if len(runner.commands) != 0 {
		t.Fatalf("the runner was called with %q", runner.commands)
	}
}

// legacyInputHash is the v1 recipe as it was before the placeholder fields existed. An Input that sets none of
// them must hash exactly as before, or every cached verdict of an existing project would be orphaned.
func legacyInputHash(in Input) string {
	h := sha256.New()
	for _, p := range []string{"v1", in.ProjectID, in.ConfigHash, in.JobKey, in.RowKey, in.ToolchainSHA256} {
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
	return hex.EncodeToString(h.Sum(nil))
}

func TestInputHashIsUnchangedWhenNoPlaceholderFieldIsSet(t *testing.T) {
	in := baseInput(t)
	if got, want := InputHash(in), legacyInputHash(in); got != want {
		t.Fatalf("InputHash moved for an input without placeholder fields: %s vs %s", got, want)
	}
}

func TestInputHashChangesWithEachPlaceholderField(t *testing.T) {
	base := baseInput(t)
	seen := map[string]string{InputHash(base): "none"}
	for name, mutate := range map[string]func(*Input){
		"function":      func(in *Input) { in.Function = "f" },
		"target":        func(in *Input) { in.Target = "t" },
		"compiler_dir":  func(in *Input) { in.CompilerDir = "c" },
		"symbols":       func(in *Input) { in.Symbols = "s" },
		"symbols_pin":   func(in *Input) { in.SymbolsSHA256 = "pin" },
		"functions":     func(in *Input) { in.Functions = "/l.toml" },
		"functions_pin": func(in *Input) { in.FunctionsSHA256 = "pin" },
		"runner":        func(in *Input) { in.Runner = "wine" },
		"target_pins":   func(in *Input) { in.TargetSHA256 = []string{"aa"} },
	} {
		in := base
		mutate(&in)
		h := InputHash(in)
		if other, dup := seen[h]; dup {
			t.Errorf("setting %s gives the same hash as %s", name, other)
		}
		seen[h] = name
	}
}
