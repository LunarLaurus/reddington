package onboarding

import (
	"path/filepath"
	"strings"
	"testing"
)

func repoRoot(t *testing.T) string {
	t.Helper()
	return filepath.Clean(filepath.Join("..", ".."))
}

func TestLoadProjectAcceptsBodyHarvestConfig(t *testing.T) {
	path := filepath.Join(repoRoot(t), "internal", "config", "testdata", "body-harvest.toml")
	p, err := LoadProject(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(p.ProjectID, "github-com-jaytheham-body-harvest-decompilation-") {
		t.Fatalf("project id = %q", p.ProjectID)
	}
	if len(p.ConfigHash) != 64 {
		t.Fatalf("config hash = %q", p.ConfigHash)
	}
}

func TestSecondProjectOnboardsByConfigOnly(t *testing.T) {
	bhPath := filepath.Join(repoRoot(t), "internal", "config", "testdata", "body-harvest.toml")
	secondPath := filepath.Join(repoRoot(t), "testdata", "configs", "second-project.example.toml")
	bh, err := LoadProject(bhPath)
	if err != nil {
		t.Fatal(err)
	}
	second, err := LoadProject(secondPath)
	if err != nil {
		t.Fatal(err)
	}
	if bh.ProjectID == second.ProjectID {
		t.Fatal("two different projects share an id")
	}
	if bh.ConfigHash == second.ConfigHash {
		t.Fatal("two different configs share a hash")
	}
	if bh.Config.Server.URL == second.Config.Server.URL {
		t.Fatal("second project did not override its coordinator")
	}
	if bh.Config.Toolchain.CompilerDir == second.Config.Toolchain.CompilerDir {
		t.Fatal("second project did not declare its own compiler")
	}
	if bh.Config.Work.ShardCount == second.Config.Work.ShardCount {
		t.Fatal("second project did not declare its own sharding")
	}
}

func TestLoadProjectRejectsMissingFile(t *testing.T) {
	if _, err := LoadProject(filepath.Join(repoRoot(t), "does-not-exist.toml")); err == nil {
		t.Fatal("missing config accepted")
	}
}
