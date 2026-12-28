package configcheck

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/projectcheck/projecttest"
)

const validConfigTOML = `# PLACEHOLDER HASHES: synthetic digests, real repository URL.

[project]
id = "body-harvest"
repo = "https://github.com/jaytheham/body-harvest-decompilation"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[rom]
name = "baserom.us.z64"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]

[server]
url = "https://pah.example.com"
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

[toolchain]
mode = "local"
compiler_dir = "tools/ido5.3_recomp"
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
extra_assets = ["mips-linux-gnu", "splat", "rnc_propack_source"]

[assets]
manifest = "assets.json"

[build]
command = "make -j{n} VERSION=us QUIET=1"
verify_command = "make verify"
match_gate = "rom-sha1"

[work]
generators = ["permute"]
shard_count = 512
salt = "0123456789abcdef"
`

func TestRunPrintsProjectIDAndHash(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(validConfigTOML), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{path}, &out, &errOut); code != 0 {
		t.Fatalf("run exit = %d, stderr = %q", code, errOut.String())
	}
	if errOut.Len() != 0 {
		t.Fatalf("unexpected stderr: %q", errOut.String())
	}
	got := out.String()
	if !strings.HasPrefix(got, "project_id: ") {
		t.Fatalf("output missing project id: %q", got)
	}
	if !strings.Contains(got, "\nconfig_hash: ") {
		t.Fatalf("output missing config hash: %q", got)
	}
	lines := strings.Split(strings.TrimSpace(got), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected exactly 3 output lines, got %q", got)
	}
	hash := strings.TrimPrefix(lines[1], "config_hash: ")
	if len(hash) != 64 {
		t.Fatalf("config hash length = %d, want 64", len(hash))
	}
	if lines[2] != "hash_version: 2" {
		t.Fatalf("version line = %q", lines[2])
	}
	id := strings.TrimPrefix(lines[0], "project_id: ")
	if id == "" || strings.Contains(id, hash[:12]) {
		t.Fatalf("project id %q is empty or carries the hash", id)
	}
}

func TestRunShowsThePRLabelsOfTheConfig(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	text := validConfigTOML + "\n[landing]\npr_labels = [\"minor\", \"type/feature\"]\n"
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{path}, &out, &errOut); code != 0 {
		t.Fatalf("run exit = %d, stderr = %q", code, errOut.String())
	}
	if !strings.HasSuffix(out.String(), "\npr_labels: minor, type/feature\n") {
		t.Fatalf("output = %q", out.String())
	}
}

func TestProjectModeChecksTheFilesOfACheckout(t *testing.T) {
	root := projecttest.Write(t, "")
	var out, errOut bytes.Buffer
	if code := run([]string{"project", root}, &out, &errOut); code != 0 {
		t.Fatalf("exit = %d, stderr = %q", code, errOut.String())
	}
	if !strings.HasPrefix(out.String(), "project_id: ") || !strings.Contains(out.String(), "\nconfig_hash: ") {
		t.Fatalf("output = %q", out.String())
	}
	if err := os.Remove(filepath.Join(root, ".reddington", "open.toml")); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"project", root}, &out, &errOut); code != 1 || !strings.Contains(errOut.String(), "work.open") {
		t.Fatalf("a missing open list: exit = %d, stderr = %q", code, errOut.String())
	}
	if code := run([]string{"project", root, "extra"}, &out, &errOut); code != 2 {
		t.Fatalf("too many arguments: exit = %d", code)
	}
}

func TestRunNeedsExactlyOnePath(t *testing.T) {
	for _, args := range [][]string{{}, {"a", "b"}} {
		var out, errOut bytes.Buffer
		if code := run(args, &out, &errOut); code != 2 {
			t.Fatalf("run(%v) exit = %d, want 2", args, code)
		}
		if !strings.Contains(errOut.String(), "usage") {
			t.Fatalf("run(%v) stderr = %q, want usage", args, errOut.String())
		}
	}
}

func TestRunReportsLoadFailure(t *testing.T) {
	var out, errOut bytes.Buffer
	code := run([]string{filepath.Join(t.TempDir(), "absent.toml")}, &out, &errOut)
	if code != 1 {
		t.Fatalf("run exit = %d, want 1", code)
	}
	if !strings.Contains(errOut.String(), "config check") {
		t.Fatalf("stderr = %q", errOut.String())
	}
	if out.Len() != 0 {
		t.Fatalf("stdout = %q, want empty", out.String())
	}
}
