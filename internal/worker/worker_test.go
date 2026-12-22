package worker

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeWorkerConfig(t *testing.T, generators string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "config.toml")
	document := `[project]
id = "loop-project"
repo = "https://github.com/example/loop-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"
[rom]
name = "loop.rom"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]
[server]
url = "https://coordinator.example.org"
[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
[assets]
manifest = "assets.json"
[build]
command = "make"
verify_command = "make verify"
match_gate = "rom-sha1"
[work]
generators = ` + generators + `
shard_count = 4
salt = "0123456789abcdef"
`
	if err := os.WriteFile(path, []byte(document), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestUnimplementedGeneratorIsRejected(t *testing.T) {
	treeDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(treeDir, "a.c"), []byte("int a;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	key := ExplicitKey{Seed: "unused"}

	_, err := Run(context.Background(), Options{
		ConfigPath: writeWorkerConfig(t, `["mine-diffs"]`), TreeDir: treeDir,
		ContributorID: "ada", Generator: "mine-diffs", Keys: key,
	})
	if err == nil {
		t.Fatal("unimplemented generator was accepted")
	}

	_, err = Run(context.Background(), Options{
		ConfigPath: writeWorkerConfig(t, `["permute"]`), TreeDir: treeDir,
		ContributorID: "ada", Generator: "solve:regs", Keys: key,
	})
	// solve:regs is implemented but not declared in this config.
	if err == nil || !strings.Contains(err.Error(), "does not declare generator") {
		t.Fatalf("undeclared generator error = %v", err)
	}
}

func TestLoadTreeSkipsLocalStateDirs(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".git", "config"), []byte("secret"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(root, ".reddington"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, ".reddington", "config.toml"), []byte("local"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src.c"), []byte("int a;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	files, err := LoadTree(root)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 1 || files["src.c"] == nil {
		t.Fatalf("tree = %v, want only src.c", files)
	}
	first := treeHash(files)
	again := treeHash(files)
	if first != again || len(first) != 64 {
		t.Fatalf("tree hash = %q / %q", first, again)
	}
}
