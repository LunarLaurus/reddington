package trusted

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/attribution"
	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/verify"
)

type recordingRunner struct {
	commands []string
}

func (r *recordingRunner) Run(dir, command string, env []string) (string, string, error) {
	r.commands = append(r.commands, command)
	return "SAME", "", nil
}

// writeFunctionList writes a one-entry function list and returns its SHA-256, the digest a coordinator would serve.
func writeFunctionList(t *testing.T, path, name, source string) string {
	t.Helper()
	return writeListText(t, path, listText(name, source, 6))
}

// listText is a one-entry function list. A different size gives a different file, so a different digest.
func listText(name, source string, size int) string {
	lines := []string{
		"[[function]]",
		fmt.Sprintf("name = %q", name),
		fmt.Sprintf("source = %q", source),
		`address = "0x00401000"`,
		fmt.Sprintf("size = %d", size),
		`flags = "-3"`,
		"",
	}
	return strings.Join(lines, "\n")
}

// openListText is the open list the fixtures write beside the matched list; openListSHA is its digest.
var (
	openListText = listText("ww_1", "f.cpp", 7)
	openListSHA  = func() string { sum := sha256.Sum256([]byte(openListText)); return hex.EncodeToString(sum[:]) }()
)

func writeListText(t *testing.T, path, text string) string {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// fixtureBase is the base commit the fixture's manifest serves.
var fixtureBase = strings.Repeat("b", 40)

// served is the run data of the fixture's manifest: the base and the digest of the function list in dir.
func served(t *testing.T, dir string) protocol.RunData {
	t.Helper()
	return protocol.RunData{BaseCommit: fixtureBase, Functions: functionsPin(t, dir)}
}

// functionsPin is the SHA-256 of the matched function list the fixture wrote in dir.
func functionsPin(t *testing.T, dir string) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, "functions.toml"))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// funcBytesSetup is a func-bytes project: config, pinned target, base tree and toolchain.
func funcBytesSetup(t *testing.T, mutate ...func(*config.Config)) (cfgDir string, run func(runner verify.Runner, fb *FuncBytes, opts ...Option) (Result, error), target string) {
	t.Helper()
	return funcBytesSetupPatch(t, map[string][]byte{"f.cpp": []byte("// flags=-3 -O1\n")}, mutate...)
}

// funcBytesSetupPatch is funcBytesSetup with the files the candidate sends.
func funcBytesSetupPatch(t *testing.T, patch map[string][]byte, mutate ...func(*config.Config)) (cfgDir string, run func(runner verify.Runner, fb *FuncBytes, opts ...Option) (Result, error), target string) {
	t.Helper()
	cfg := testConfig(t)
	cfg.Build.MatchGate = "func-bytes"
	cfg.Build.VerifyCommand = "gate --target {target} --function {function} --compiler-dir {compiler_dir} --functions {functions} " +
		"--functions-sha256 {functions_sha256} --runner {runner} --symbols {symbols}"
	cfg.Toolchain.Runner = "wine"
	dir := t.TempDir()
	writeFunctionList(t, filepath.Join(dir, "functions.toml"), "ww_1", "f.cpp")
	writeListText(t, filepath.Join(dir, "open.toml"), openListText)
	target = filepath.Join(dir, "WIDGET.EXE")
	if err := os.WriteFile(target, []byte("the pinned exe"), 0o600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("the pinned exe"))
	cfg.Target = &config.Target{Kind: "pe-exe", Name: "WIDGET.EXE", Hashes: []string{hex.EncodeToString(sum[:])}}
	base := filepath.Join(dir, "tree")
	toolchain := filepath.Join(dir, "cc")
	for _, d := range []string{base, toolchain} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(base, "f.cpp"), []byte("int f();\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolchain, "cc"), []byte("compiler"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Toolchain.CompilerDirSHA256 = verify.HashDir(toolchain)
	for _, m := range mutate {
		m(cfg)
	}
	// A FuncBytes without run data gets the fixture's manifest (served); a test that needs other digests gives its own.
	run = func(runner verify.Runner, fb *FuncBytes, opts ...Option) (Result, error) {
		if fb != nil && fb.RunData == (protocol.RunData{}) {
			fb.RunData = served(t, dir)
		}
		sub := Submission{
			ProjectID: "p", ConfigHash: "h", JobKey: "j", Row: protocol.ResultRow{Key: "k", Outcome: "match"},
			Candidate:     engine.Candidate{Name: "flags:-3 -O1", Kind: "flags", Files: patch},
			CreateOptions: prbot.CreateOptions{Repo: "example/repo", Base: "master", Head: "h", Title: "t"},
			Identity:      attribution.Identity{Name: "Ada Lovelace", Email: "ada@example.org", Login: "ada"},
			FuncBytes:     fb,
		}
		return New(verify.New(runner, nil), opts...).Process(context.Background(), cfg, base, toolchain, sub)
	}
	return dir, run, target
}

func TestAFuncBytesSubmissionFillsEveryPlaceholderFromTypedDataTheManifestAndTheConfig(t *testing.T) {
	dir, run, target := funcBytesSetup(t)
	runner := &recordingRunner{}
	_, err := run(runner, &FuncBytes{
		Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "functions.toml"), Symbols: filepath.Join(dir, "symbols.toml"),
	})
	if err != nil {
		t.Fatalf("Process: %v", err)
	}
	if len(runner.commands) == 0 {
		t.Fatal("the verifier ran nothing")
	}
	got := filepath.ToSlash(runner.commands[0])
	for _, want := range []string{
		"--function ww_1", "--target " + filepath.ToSlash(target), "--functions " + filepath.ToSlash(filepath.Join(dir, "functions.toml")),
		"--functions-sha256 " + functionsPin(t, dir), "--runner wine", "--symbols " + filepath.ToSlash(filepath.Join(dir, "symbols.toml")),
		"--compiler-dir ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the command lacks %q: %s", want, got)
		}
	}
}

func TestAFuncBytesProjectNeedsTheTypedData(t *testing.T) {
	_, run, _ := funcBytesSetup(t)
	runner := &recordingRunner{}
	if _, err := run(runner, nil); err == nil || !strings.Contains(err.Error(), "func-bytes") || len(runner.commands) != 0 {
		t.Fatalf("err = %v, commands %v: a func-bytes submission without typed data must be refused before the gate", err, runner.commands)
	}
	if _, err := run(runner, &FuncBytes{Function: "ww_1"}); err == nil || len(runner.commands) != 0 {
		t.Fatalf("a submission with no target was accepted: %v", err)
	}
}

func TestTheTargetMustBeThePinnedFile(t *testing.T) {
	dir, run, _ := funcBytesSetup(t)
	other := filepath.Join(dir, "OTHER.EXE")
	if err := os.WriteFile(other, []byte("another file"), 0o600); err != nil {
		t.Fatal(err)
	}
	runner := &recordingRunner{}
	_, err := run(runner, &FuncBytes{Function: "ww_1", Target: other, FunctionsFile: filepath.Join(dir, "functions.toml"), Symbols: "/l/s.toml"})
	if !errors.Is(err, ErrNotVerified) && (err == nil || !strings.Contains(err.Error(), "SHA-256")) {
		t.Fatalf("err = %v", err)
	}
	if len(runner.commands) != 0 {
		t.Fatalf("the gate ran against an unpinned target: %v", runner.commands)
	}
}

func TestAnOpenFunctionIsRefusedWithoutTheServedDigestOfTheOpenList(t *testing.T) {
	dir, run, target := funcBytesSetup(t)
	runner := &recordingRunner{}
	fb := &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "open.toml"), Symbols: filepath.Join(dir, "s.toml"), OpenList: true}
	if _, err := run(runner, fb); err == nil || !strings.Contains(err.Error(), "serves no SHA-256 for the open list") ||
		len(runner.commands) != 0 {
		t.Fatalf("an open list the manifest serves no digest for: err %v, commands %v", err, runner.commands)
	}
}

func TestAnOpenListRunUsesTheServedOpenDigestInTheCommand(t *testing.T) {
	dir, run, target := funcBytesSetup(t)
	runner := &recordingRunner{}
	run2 := served(t, dir)
	run2.Open = openListSHA
	fb := &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "open.toml"), Symbols: filepath.Join(dir, "s.toml"), OpenList: true,
		RunData: run2}
	if _, err := run(runner, fb); err != nil {
		t.Fatal(err)
	}
	got := runner.commands[0]
	if !strings.Contains(got, "--functions-sha256 "+openListSHA) || strings.Contains(got, functionsPin(t, dir)) {
		t.Fatalf("the command uses the wrong digest: %s", got)
	}
}

// A list that is not the one the coordinator serves is refused before the gate runs, and the message names the file, both
// digests and the base. The config holds no pin to fall back to.
func TestAListWhoseDigestIsNotTheServedOneIsRefusedBeforeTheGate(t *testing.T) {
	dir, run, target := funcBytesSetup(t)
	runner := &recordingRunner{}
	other := served(t, dir)
	other.Functions = strings.Repeat("0", 64)
	file := filepath.Join(dir, "functions.toml")
	_, err := run(runner, &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: file, RunData: other})
	if err == nil || len(runner.commands) != 0 {
		t.Fatalf("err = %v, commands %v", err, runner.commands)
	}
	for _, want := range []string{file, functionsPin(t, dir), strings.Repeat("0", 64), fixtureBase} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %q: %v", want, err)
		}
	}
}

func TestTheSymbolMapDigestComesFromTheManifest(t *testing.T) {
	dir, run, target := funcBytesSetup(t, func(c *config.Config) {
		c.Work.Symbols = "symbols.toml"
		c.Build.VerifyCommand += " --symbols-sha256 {symbols_sha256}"
	})
	symbols := filepath.Join(dir, "symbols.toml")
	digest := writeListText(t, symbols, "[[symbol]]\nname = \"g\"\naddress = \"0x00403000\"\n")
	runner := &recordingRunner{}
	runData := served(t, dir)
	runData.Symbols = digest
	fb := &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "functions.toml"), Symbols: symbols, RunData: runData}
	if _, err := run(runner, fb); err != nil {
		t.Fatalf("Process: %v", err)
	}
	if got := runner.commands[0]; !strings.Contains(got, "--symbols-sha256 "+digest) {
		t.Fatalf("the command does not carry the served digest of the symbol map: %s", got)
	}
	// A map that is not the served one is refused before the gate.
	runner = &recordingRunner{}
	runData.Symbols = strings.Repeat("7", 64)
	fb.RunData = runData
	if _, err := run(runner, fb); err == nil || !strings.Contains(err.Error(), "symbol map (work.symbols)") || len(runner.commands) != 0 {
		t.Fatalf("a symbol map that is not the served one: err %v, commands %v", err, runner.commands)
	}
}

func TestAConfigThatNamesASymbolMapRefusesASubmissionWithoutTheFile(t *testing.T) {
	_, run, target := funcBytesSetup(t, func(c *config.Config) {
		c.Work.Symbols = "symbols.toml"
	})
	runner := &recordingRunner{}
	dir := filepath.Dir(target)
	fb := &FuncBytes{Function: "ww_1", Target: target, FunctionsFile: filepath.Join(dir, "functions.toml")}
	if _, err := run(runner, fb); err == nil || len(runner.commands) != 0 {
		t.Fatalf("err = %v, commands %v: the gate ran without the symbol map", err, runner.commands)
	}
}
