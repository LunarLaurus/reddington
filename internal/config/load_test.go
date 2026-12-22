package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadValidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, validTOML(), 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate(loaded): %v", err)
	}
}

func TestLoadBodyHarvestExample(t *testing.T) {
	path := filepath.Join("testdata", "body-harvest.toml")
	c, err := Load(path)
	if err != nil {
		t.Fatalf("Load(%s): %v", path, err)
	}
	if c.Project.Repo != "https://github.com/jaytheham/body-harvest-decompilation" {
		t.Fatalf("unexpected repo %q", c.Project.Repo)
	}
	if c.Toolchain.CompilerDir != "tools/ido5.3_recomp" {
		t.Fatalf("unexpected compiler dir %q", c.Toolchain.CompilerDir)
	}
}

func TestLoadRejectsInvalidFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	src := mustReplace(validFixtureTOML, "shard_count = 512", "shard_count = -3")
	if err := os.WriteFile(path, src, 0o644); err != nil {
		t.Fatal(err)
	}
	c, err := Load(path)
	if err == nil {
		t.Fatalf("Load accepted invalid config: %+v", c)
	}
	if !strings.Contains(err.Error(), "work.shard_count") {
		t.Fatalf("error %q does not mention work.shard_count", err)
	}
}

func TestLoadRejectsMissingFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "absent.toml")
	if c, err := Load(path); err == nil {
		t.Fatalf("Load accepted missing file: %+v", c)
	}
}
