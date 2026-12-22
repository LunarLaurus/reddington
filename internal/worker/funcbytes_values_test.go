package worker

import (
	"strings"
	"testing"

	"reddington/internal/config"
)

func TestTheDefaultScorerPassesTheListItsPinAndTheRunner(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --functions {functions} --functions-sha256 {functions_sha256} --runner {runner}"
	cfg.Work.FunctionsSHA256 = strings.Repeat("ab", 32)
	cfg.Toolchain.Runner = "wine"
	s, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: "/l/functions.toml"})
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{
		"functions": "/l/functions.toml", "functions_sha256": strings.Repeat("ab", 32), "runner": "wine",
	} {
		if s.Values[k] != want {
			t.Errorf("value %s = %q, want %q", k, s.Values[k], want)
		}
	}
}

func TestTheRunnerDefaultsToNative(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --runner {runner}"
	s, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c"})
	if err != nil {
		t.Fatal(err)
	}
	if s.Values["runner"] != "native" {
		t.Fatalf("runner = %q, want native", s.Values["runner"])
	}
}

func TestTheScorerIsBuildableOutsideThePackage(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --function {function}"
	s, err := NewFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c"})
	if err != nil || s.Command != cfg.Build.VerifyCommand || s.Values["function"] != "f" {
		t.Fatalf("scorer = %+v, err %v", s, err)
	}
	if _, ok := s.Runner.(ExecRunner); !ok {
		t.Fatalf("runner = %T, want the exec runner the worker uses", s.Runner)
	}
}

func TestAnOpenListIsPinnedByItsOwnDigest(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --functions {functions} --functions-sha256 {functions_sha256}"
	cfg.Work.FunctionsSHA256 = strings.Repeat("aa", 32)
	cfg.Work.OpenSHA256 = strings.Repeat("bb", 32)
	matched, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: "/l/functions.toml"})
	if err != nil || matched.Values["functions_sha256"] != strings.Repeat("aa", 32) {
		t.Fatalf("the matched list: %v, %v", matched.Values, err)
	}
	open, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: "/l/open.toml", OpenList: true})
	if err != nil || open.Values["functions_sha256"] != strings.Repeat("bb", 32) {
		t.Fatalf("the open list: %v, %v", open.Values, err)
	}
	// An open list the config does not pin is refused rather than run without a pin.
	cfg.Work.OpenSHA256 = ""
	if _, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: "/l/open.toml", OpenList: true}); err == nil {
		t.Fatal("an open list with no pin in the config was accepted")
	}
}

func TestTheScorerFillsTheSymbolMapAndItsConfigPin(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --symbols {symbols} --symbols-sha256 {symbols_sha256}"
	cfg.Work.Symbols, cfg.Work.SymbolsSHA256 = "symbols.toml", strings.Repeat("cc", 32)
	s, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", SymbolsFile: "/l/symbols.toml"})
	if err != nil || s.Values["symbols"] != "/l/symbols.toml" || s.Values["symbols_sha256"] != strings.Repeat("cc", 32) {
		t.Fatalf("values = %v, err %v", s.Values, err)
	}
	// A config that pins a map is never scored without the file.
	if _, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c"}); err == nil {
		t.Fatal("a pinned symbol map with no file was accepted")
	}
	// Without a pinned map there is nothing to fill.
	cfg.Work.Symbols, cfg.Work.SymbolsSHA256 = "", ""
	s, err = defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", SymbolsFile: "/l/symbols.toml"})
	if err != nil || s.Values["symbols_sha256"] != "" {
		t.Fatalf("values = %v, err %v", s.Values, err)
	}
}
