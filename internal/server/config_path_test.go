package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAProjectMayNameItsConfigFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	want := DefaultConfig()
	want.Projects = []ProjectConfig{
		{ProjectID: "a", ConfigHash: strings.Repeat("a", 64), ConfigPath: "/srv/projects/a/.reddington/config.toml"},
		{ProjectID: "b", ConfigHash: strings.Repeat("b", 64)},
	}
	if err := SaveConfig(path, want); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	// An omitted path stays omitted, so the file of a project without a kit does not change shape.
	if strings.Count(string(raw), "config_path") != 1 {
		t.Fatalf("config_path appears %d times in %s", strings.Count(string(raw), "config_path"), raw)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if got.Projects[0].ConfigPath != "/srv/projects/a/.reddington/config.toml" || got.Projects[1].ConfigPath != "" {
		t.Fatalf("projects = %+v", got.Projects)
	}
}
