package config

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var updateGolden = flag.Bool("update", false, "rewrite golden files")

// reorderedTOML carries the same values as validFixtureTOML with tables and
// keys shuffled, with extra comments and whitespace. It must hash identically.
const reorderedTOML = `# PLACEHOLDER HASHES: synthetic digests, real repository URL.

[work]

  salt    =    "0123456789abcdef"

shard_count = 512

generators = ["permute"]

[assets]
manifest = "assets.json"

[build]
verify_command = "make verify"
match_gate     = "rom-sha1"
command        = "make -j{n} VERSION=us QUIET=1"

[toolchain]
extra_assets = ["mips-linux-gnu", "splat", "rnc_propack_source"]
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
compiler_dir = "tools/ido5.3_recomp"
mode = "local"

[server]
public_key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
url = "https://pah.example.com"

[rom]
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]
name = "baserom.us.z64"

[project]
base_commit = "0123456789abcdef0123456789abcdef01234567"
repo = "https://github.com/jaytheham/body-harvest-decompilation"
id = "body-harvest"
`

func readGolden(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read golden %s: %v", name, err)
	}
	return strings.TrimSpace(string(b))
}

func writeGolden(t *testing.T, name, value string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join("testdata", name), []byte(value+"\n"), 0o644); err != nil {
		t.Fatalf("write golden %s: %v", name, err)
	}
}

func TestCanonicalIsDeterministicAndRoundTrips(t *testing.T) {
	c := mustParseValid(t)
	first, err := Canonical(c)
	if err != nil {
		t.Fatalf("Canonical: %v", err)
	}
	second, err := Canonical(c)
	if err != nil {
		t.Fatalf("Canonical again: %v", err)
	}
	if string(first) != string(second) {
		t.Fatal("Canonical is not deterministic")
	}
	if !strings.HasPrefix(string(first), "[project]\n") {
		t.Fatalf("canonical bytes do not start with [project]: %q", first)
	}
	back, err := Parse(first)
	if err != nil {
		t.Fatalf("canonical bytes are not parseable: %v", err)
	}
	if err := Validate(back); err != nil {
		t.Fatalf("canonical bytes fail validation: %v", err)
	}
}

func TestConfigHashGolden(t *testing.T) {
	c := mustParseValid(t)
	got, err := ConfigHash(c)
	if err != nil {
		t.Fatalf("ConfigHash: %v", err)
	}
	if *updateGolden {
		writeGolden(t, "config-hash.golden", got)
		t.Logf("updated config hash golden to %s", got)
		return
	}
	want := readGolden(t, "config-hash.golden")
	if got != want {
		t.Fatalf("config hash = %q, golden = %q", got, want)
	}
	if len(got) != 64 || strings.ToLower(got) != got {
		t.Fatalf("config hash is not lowercase 64-char hex: %q", got)
	}
}

func TestHashInvariantToKeyOrderAndWhitespace(t *testing.T) {
	a, err := Parse(validTOML())
	if err != nil {
		t.Fatalf("Parse(base): %v", err)
	}
	b, err := Parse([]byte(reorderedTOML))
	if err != nil {
		t.Fatalf("Parse(reordered): %v", err)
	}
	ha, err := ConfigHash(a)
	if err != nil {
		t.Fatalf("ConfigHash(base): %v", err)
	}
	hb, err := ConfigHash(b)
	if err != nil {
		t.Fatalf("ConfigHash(reordered): %v", err)
	}
	if ha != hb {
		t.Fatalf("hash changed with key order: %s != %s", ha, hb)
	}
	ca, _ := Canonical(a)
	cb, _ := Canonical(b)
	if string(ca) != string(cb) {
		t.Fatalf("canonical bytes changed:\n%s\n---\n%s", ca, cb)
	}
}

func TestConfigHashChangesWithContent(t *testing.T) {
	c := mustParseValid(t)
	base, err := ConfigHash(c)
	if err != nil {
		t.Fatalf("ConfigHash: %v", err)
	}
	c.Project.BaseCommit = sha64
	changed, err := ConfigHash(c)
	if err != nil {
		t.Fatalf("ConfigHash(changed): %v", err)
	}
	if base == changed {
		t.Fatal("hash did not change when base_commit changed")
	}
}

func TestProjectIDGoldenAndStability(t *testing.T) {
	c := mustParseValid(t)
	got, err := ProjectID(c)
	if err != nil {
		t.Fatalf("ProjectID: %v", err)
	}
	if *updateGolden {
		writeGolden(t, "project-id.golden", got)
		t.Logf("updated project id golden to %s", got)
		return
	}
	want := readGolden(t, "project-id.golden")
	if got != want {
		t.Fatalf("project id = %q, golden = %q", got, want)
	}
	hash, err := ConfigHash(c)
	if err != nil {
		t.Fatalf("ConfigHash: %v", err)
	}
	if !strings.HasSuffix(got, "-"+hash[:12]) {
		t.Fatalf("project id %q does not end with first 12 hash chars %q", got, hash[:12])
	}
	again, err := ProjectID(c)
	if err != nil || again != got {
		t.Fatalf("ProjectID not stable: %q / %v", again, err)
	}
}
