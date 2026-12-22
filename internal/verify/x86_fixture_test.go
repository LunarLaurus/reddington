package verify

import (
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
)

// TestX86ExampleConfigCommandsExpandWithTheVerifiersPlaceholders keeps the example config and the expander in
// step: both commands must expand with the real placeholders and leave no brace behind.
func TestX86ExampleConfigCommandsExpandWithTheVerifiersPlaceholders(t *testing.T) {
	cfg, err := config.Load(filepath.Join("..", "config", "testdata", "widget-workshop.toml"))
	if err != nil {
		t.Fatalf("load the example config: %v", err)
	}
	values := map[string]string{
		"function": "ww_0043c8a4", "target": "/data/target/WIDGET.EXE",
		"compiler_dir": "/data/compiler", "symbols": "/data/symbols.toml",
		"functions": "/data/functions.toml", "functions_sha256": strings.Repeat("a", 64), "runner": "wine",
	}
	for name, command := range map[string]string{"build.command": cfg.Build.Command, "verify_command": cfg.Build.VerifyCommand} {
		got, err := ExpandCommand(command, values)
		if err != nil {
			t.Errorf("%s %q: %v", name, command, err)
			continue
		}
		if strings.ContainsAny(got, "{}") {
			t.Errorf("%s still holds a placeholder after expansion: %q", name, got)
		}
		if !strings.HasPrefix(got, "reddington-x86gate ") {
			t.Errorf("%s should run the gate, got %q", name, got)
		}
	}
}
