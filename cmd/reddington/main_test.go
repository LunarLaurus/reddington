package main

import (
	"os"
	"slices"
	"testing"

	"reddington/internal/selfgate"
)

func TestMainUsesItsOwnGate(t *testing.T) {
	defer selfgate.Use("")
	useOwnGate()
	exe, err := os.Executable()
	if err != nil || selfgate.Path() != exe {
		t.Errorf("gate %q, want %q (%v)", selfgate.Path(), exe, err)
	}
}

// TestTheRegisteredTools: a tool that a machine reads, or whose checkout a gate runs in, must not start a refresh.
func TestTheRegisteredTools(t *testing.T) {
	var names, refreshes []string
	for _, tool := range app().Tools {
		names = append(names, tool.Name)
		if tool.Refreshes {
			refreshes = append(refreshes, tool.Name)
		}
		if tool.Program == nil || tool.Main == nil || tool.Summary == "" {
			t.Errorf("%s: incomplete registration", tool.Name)
		}
	}
	if want := []string{"assets", "config-check", "mcp", "mipsgate", "tools", "verifier", "worker", "x86gate"}; !slices.Equal(names, want) {
		t.Errorf("tools %v, want %v", names, want)
	}
	if !slices.Equal(refreshes, []string{"tools"}) {
		t.Errorf("tools that refresh: %v", refreshes)
	}
}
