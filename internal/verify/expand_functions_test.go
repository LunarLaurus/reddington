package verify

import (
	"strings"
	"testing"
)

func TestExpandCommandFillsTheFunctionListRunnerAndPin(t *testing.T) {
	got, err := ExpandCommand(
		"gate --functions {functions} --functions-sha256 {functions_sha256} --runner {runner} --strict-paths",
		map[string]string{"functions": "/data/lists/functions.toml", "functions_sha256": strings.Repeat("ab", 32), "runner": "wine"})
	want := "gate --functions /data/lists/functions.toml --functions-sha256 " + strings.Repeat("ab", 32) + " --runner wine --strict-paths"
	if err != nil || got != want {
		t.Fatalf("got %q, %v\nwant %q", got, err, want)
	}
}

func TestExpandCommandChecksTheNewPlaceholderValues(t *testing.T) {
	for _, c := range []struct{ name, value string }{
		{"functions", "-evil"}, {"functions", "a b"}, {"functions", "a{b}"}, {"functions", ""},
		{"functions_sha256", "x\ny"}, {"runner", "--help"}, {"runner", ""},
	} {
		if _, err := ExpandCommand("gate {"+c.name+"}", map[string]string{c.name: c.value}); err == nil {
			t.Errorf("{%s} = %q was accepted", c.name, c.value)
		}
	}
}

func TestInputSuppliesTheNewPlaceholders(t *testing.T) {
	in := Input{Functions: "/l/functions.toml", FunctionsSHA256: strings.Repeat("0", 64), Runner: "native"}
	got := in.placeholders()
	if got["functions"] != "/l/functions.toml" || got["functions_sha256"] != strings.Repeat("0", 64) || got["runner"] != "native" {
		t.Fatalf("placeholders = %v", got)
	}
}

func TestExpandCommandFillsTheSymbolMapAndItsPin(t *testing.T) {
	got, err := ExpandCommand("gate --symbols {symbols} --symbols-sha256 {symbols_sha256}",
		map[string]string{"symbols": "/data/lists/symbols.toml", "symbols_sha256": strings.Repeat("cd", 32)})
	want := "gate --symbols /data/lists/symbols.toml --symbols-sha256 " + strings.Repeat("cd", 32)
	if err != nil || got != want {
		t.Fatalf("got %q, %v\nwant %q", got, err, want)
	}
	for _, c := range []struct{ name, value string }{
		{"symbols", "-evil"}, {"symbols", "a b"}, {"symbols", "a{b}"}, {"symbols", ""},
		{"symbols_sha256", "x\ny"}, {"symbols_sha256", "-1"}, {"symbols_sha256", ""},
	} {
		if _, err := ExpandCommand("gate {"+c.name+"}", map[string]string{c.name: c.value}); err == nil {
			t.Errorf("{%s} = %q was accepted", c.name, c.value)
		}
	}
	in := Input{Symbols: "/l/symbols.toml", SymbolsSHA256: strings.Repeat("0", 64)}
	if p := in.placeholders(); p["symbols"] != "/l/symbols.toml" || p["symbols_sha256"] != strings.Repeat("0", 64) {
		t.Fatalf("placeholders = %v", p)
	}
}
