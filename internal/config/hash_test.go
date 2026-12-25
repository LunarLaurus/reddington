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
	if !strings.HasPrefix(string(first), "hash_version = 2\n\n[project]\n") {
		t.Fatalf("canonical bytes do not start with the version and [project]: %q", first)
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

// TestHashV2FieldTable changes one field at a time, for every row of the hash v2 field table, and checks that the
// hash moves for the identity fields and for no other. The ROM fixture carries the optional [landing]-free shape, so
// the fields that only an x86 config has are covered by TestHashV2FieldTableX86.
func TestHashV2FieldTable(t *testing.T) {
	hashed := map[string]func(c *Config){
		"project.id":                    func(c *Config) { c.Project.ID = "other-project" },
		"project.repo":                  func(c *Config) { c.Project.Repo = "https://github.com/other/repo" },
		"rom.sha256":                    func(c *Config) { c.ROM.Hashes = []string{sha64} },
		"rom.sha256 (a second entry)":   func(c *Config) { c.ROM.Hashes = append(c.ROM.Hashes, sha64) },
		"toolchain.compiler_id":         func(c *Config) { c.Toolchain.CompilerID = "other-compiler" },
		"toolchain.compiler_dir_sha256": func(c *Config) { c.Toolchain.CompilerDirSHA256 = sha64 },
		"toolchain.extra_assets":        func(c *Config) { c.Toolchain.ExtraAssets = []string{"splat"} },
		"build.command":                 func(c *Config) { c.Build.Command = "make" },
		"build.verify_command":          func(c *Config) { c.Build.VerifyCommand = "make check" },
		"build.match_gate":              func(c *Config) { c.Build.MatchGate = "rom-sha256" },
		"work.shard_count":              func(c *Config) { c.Work.ShardCount = 64 },
		"work.salt":                     func(c *Config) { c.Work.Salt = "fedcba9876543210" },
	}
	notHashed := map[string]func(c *Config){
		"rom.name":                func(c *Config) { c.ROM.Name = "renamed.z64" },
		"toolchain.mode":          func(c *Config) { c.Toolchain.Mode = "remote" },
		"toolchain.runner":        func(c *Config) { c.Toolchain.Runner = RunnerWine },
		"toolchain.compiler_dir":  func(c *Config) { c.Toolchain.CompilerDir = "elsewhere" },
		"assets.manifest":         func(c *Config) { c.Assets.Manifest = "other.json" },
		"work.generators":         func(c *Config) { c.Work.Generators = []string{"permute", "flags"} },
		"work.functions":          func(c *Config) { c.Work.Functions, c.Work.FunctionsSHA256 = "f.toml", sha64 },
		"work.open":               func(c *Config) { c.Work.Open, c.Work.OpenSHA256 = "o.toml", sha64 },
		"work.symbols":            func(c *Config) { c.Work.Symbols, c.Work.SymbolsSHA256 = "s.toml", sha64 },
		"project.base_commit":     func(c *Config) { c.Project.BaseCommit = sha64 },
		"server.url":              func(c *Config) { c.Server.URL = "https://other.example.com" },
		"server.public_key":       func(c *Config) { c.Server.PublicKey = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" },
		"agent.mcp":               func(c *Config) { c.Agent = &Agent{MCP: "off"} },
		"landing.pr_labels":       func(c *Config) { c.Landing = &Landing{PRLabels: []string{"minor"}} },
		"landing.pr_labels (two)": func(c *Config) { c.Landing = &Landing{PRLabels: []string{"minor", "type/x"}} },
	}
	assertFieldTable(t, mustParseValid, hashed, notHashed)
}

// TestHashV2FieldTableX86 is TestHashV2FieldTable for the fields only a target project has.
func TestHashV2FieldTableX86(t *testing.T) {
	load := func(t *testing.T) *Config {
		t.Helper()
		c, err := Parse([]byte(loadX86Fixture(t)))
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	hashed := map[string]func(c *Config){
		"target.kind":   func(c *Config) { c.Target.Kind = "other-kind" },
		"target.sha256": func(c *Config) { c.Target.Hashes = []string{sha64} },
	}
	notHashed := map[string]func(c *Config){
		"target.name": func(c *Config) { c.Target.Name = "RENAMED.EXE" },
	}
	assertFieldTable(t, load, hashed, notHashed)
}

func assertFieldTable(
	t *testing.T, load func(*testing.T) *Config, hashed, notHashed map[string]func(*Config),
) {
	t.Helper()
	base, err := ConfigHash(load(t))
	if err != nil {
		t.Fatalf("ConfigHash: %v", err)
	}
	for name, mutate := range hashed {
		c := load(t)
		mutate(c)
		got, err := ConfigHash(c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got == base {
			t.Errorf("%s: the hash did not change, but this field is identity", name)
		}
	}
	for name, mutate := range notHashed {
		c := load(t)
		mutate(c)
		got, err := ConfigHash(c)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got != base {
			t.Errorf("%s: the hash changed, but this field is not identity", name)
		}
	}
}

func TestCanonicalBytesCarryTheVersionAndOnlyIdentity(t *testing.T) {
	canon, err := Canonical(mustParseValid(t))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(canon), "hash_version = 2\n") {
		t.Fatalf("the canonical bytes do not carry the version:\n%s", canon)
	}
	for _, left := range []string{"base_commit", "url", "public_key", "mode", "compiler_dir =", "manifest", "generators", "name"} {
		if strings.Contains(string(canon), left) {
			t.Errorf("the canonical bytes carry %q:\n%s", left, canon)
		}
	}
}
