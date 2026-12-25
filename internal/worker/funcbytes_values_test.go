package worker

import (
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/protocol"
)

func TestTheDefaultScorerPassesTheListItsServedDigestAndTheRunner(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --functions {functions} --functions-sha256 {functions_sha256} --runner {runner}"
	cfg.Toolchain.Runner = "wine"
	path, sum := listFile(t, listText)
	s, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: path,
		served: protocol.RunData{Functions: sum}})
	if err != nil {
		t.Fatal(err)
	}
	for k, want := range map[string]string{"functions": path, "functions_sha256": sum, "runner": "wine"} {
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
	cfg.Build.VerifyCommand = "gate --function {function} --functions {functions} --functions-sha256 {functions_sha256}"
	path, sum := listFile(t, listText)
	s, err := NewFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: path},
		protocol.RunData{Functions: sum})
	if err != nil || s.Command != cfg.Build.VerifyCommand || s.Values["function"] != "f" || s.Values["functions_sha256"] != sum {
		t.Fatalf("scorer = %+v, err %v", s, err)
	}
	if _, ok := s.Runner.(ExecRunner); !ok {
		t.Fatalf("runner = %T, want the exec runner the worker uses", s.Runner)
	}
}

func TestAnOpenListGetsTheServedDigestOfTheOpenList(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --functions {functions} --functions-sha256 {functions_sha256}"
	matchedPath, matchedSum := listFile(t, listText)
	openPath, openSum := listFile(t, "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\ngap = 16\n")
	served := protocol.RunData{Functions: matchedSum, Open: openSum}
	matched, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: matchedPath,
		served: served})
	if err != nil || matched.Values["functions_sha256"] != matchedSum {
		t.Fatalf("the matched list: %v, %v", matched.Values, err)
	}
	open, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: openPath, OpenList: true,
		served: served})
	if err != nil || open.Values["functions_sha256"] != openSum {
		t.Fatalf("the open list: %v, %v", open.Values, err)
	}
	// A list the coordinator serves no digest for is refused rather than run without one.
	served.Open = ""
	_, err = defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: openPath, OpenList: true,
		served: served})
	if err == nil || !strings.Contains(err.Error(), "serves no SHA-256 for the open list") {
		t.Fatalf("an open list with no served digest: %v", err)
	}
}

// The scorer checks the files it is given against the served digests itself, so a gate command that does not take the
// digest (and the agent bridge, whose checkout goes stale after a landing) never scores a list that is not the served one.
func TestTheScorerRefusesAListThatIsNotTheServedOne(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --function {function} --functions {functions}"
	path, _ := listFile(t, listText)
	base := strings.Repeat("c", 40)
	_, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: path,
		served: protocol.RunData{BaseCommit: base, Functions: strings.Repeat("0", 64)}})
	if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), base) {
		t.Fatalf("a function list that is not the served one: %v", err)
	}
	cfg.Work.Symbols = "symbols.toml"
	symbols, _ := listFile(t, "[[symbol]]\nname = \"_g\"\naddress = \"0x00401000\"\n")
	listPath, listSum := listFile(t, listText)
	_, err = defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", FunctionsFile: listPath,
		SymbolsFile: symbols, served: protocol.RunData{BaseCommit: base, Functions: listSum, Symbols: strings.Repeat("0", 64)}})
	if err == nil || !strings.Contains(err.Error(), "symbol map (work.symbols)") {
		t.Fatalf("a symbol map that is not the served one: %v", err)
	}
}

func TestTheScorerFillsTheSymbolMapAndItsServedDigest(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.VerifyCommand = "gate --symbols {symbols} --symbols-sha256 {symbols_sha256}"
	cfg.Work.Symbols = "symbols.toml"
	path, sum := listFile(t, "[[symbol]]\nname = \"_g\"\naddress = \"0x00401000\"\n")
	served := protocol.RunData{Symbols: sum}
	s, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", SymbolsFile: path, served: served})
	if err != nil || s.Values["symbols"] != path || s.Values["symbols_sha256"] != sum {
		t.Fatalf("values = %v, err %v", s.Values, err)
	}
	// A config that names a map is never scored without the file, nor without its served digest.
	if _, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", served: served}); err == nil {
		t.Fatal("a symbol map with no file was accepted")
	}
	if _, err := defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", SymbolsFile: path}); err == nil ||
		!strings.Contains(err.Error(), "symbol map") {
		t.Fatalf("a symbol map with no served digest: %v", err)
	}
	// Without a named map there is nothing to fill.
	cfg.Work.Symbols = ""
	s, err = defaultFuncBytesScorer(cfg, Options{Function: "f", Target: "/t", CompilerDir: "/c", SymbolsFile: path})
	if err != nil || s.Values["symbols_sha256"] != "" {
		t.Fatalf("values = %v, err %v", s.Values, err)
	}
}
