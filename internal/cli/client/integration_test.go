package client

import (
	"context"
	"strings"
	"testing"

	"reddington/internal/config"
)

const fullValidConfig = `# All digests are PLACEHOLDER values.
[project]
id = "body-harvest"
repo = "https://github.com/jaytheham/body-harvest-decompilation"
base_commit = "0123456789abcdef0123456789abcdef01234567"
[rom]
name = "baserom.us.z64"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]
[server]
url = "https://coordinator.example"
public_key = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc="
[toolchain]
mode = "local"
compiler_dir = "tools/ido5.3_recomp"
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
extra_assets = ["mips-linux-gnu"]
[assets]
manifest = "assets.json"
[build]
command = "make -j4 VERSION=us QUIET=1"
verify_command = "make verify"
match_gate = "rom-sha1"
[work]
generators = ["permute"]
shard_count = 512
salt = "0123456789abcdef"
`

// State saved by a client of hash version 1 carries the derived project id and the whole-config hash. An upgraded install
// must not keep them, even when a saved asset manifest would otherwise stop it reading the repository's config.
func TestResolverDropsProjectIDAndHashSavedBeforeHashVersion2(t *testing.T) {
	testEnv(t)
	data := []byte(fullValidConfig)
	c, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want, err := config.ConfigHash(c)
	if err != nil {
		t.Fatal(err)
	}
	stale := localConfig{
		ProjectID: "github-com-jaytheham-body-harvest-decompilation-0123456789ab", ConfigHash: strings.Repeat("9", 64),
		AssetManifest: "https://assets.example/a.json",
	}
	for name, local := range map[string]localConfig{
		"no version":      stale,
		"version 1 saved": {ProjectID: stale.ProjectID, ConfigHash: stale.ConfigHash, AssetManifest: stale.AssetManifest, HashVersion: 1},
	} {
		f := &fakeRepoFetcher{responses: map[string][]byte{defaultRepo: data}}
		r := &resolver{Env: func(string) string { return "" }, Local: local, FetchRepoConfig: f.FetchConfig}
		s, err := r.Resolve(context.Background())
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if s.ProjectID != "body-harvest" || s.ConfigHash != want {
			t.Errorf("%s: id %q hash %q, want body-harvest and %q", name, s.ProjectID, s.ConfigHash, want)
		}
		if s.AssetManifest != "https://assets.example/a.json" {
			t.Errorf("%s: the saved asset manifest was lost: %q", name, s.AssetManifest)
		}
	}
	// State saved by this version is kept as it is.
	current := localConfig{ProjectID: "kept", ConfigHash: strings.Repeat("8", 64), HashVersion: config.HashVersion,
		AssetManifest: "https://assets.example/a.json"}
	r := &resolver{Env: func(string) string { return "" }, Local: current}
	s, err := r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.ProjectID != "kept" || s.ConfigHash != current.ConfigHash {
		t.Fatalf("current state changed: id %q hash %q", s.ProjectID, s.ConfigHash)
	}
}

func TestResolverUsesCanonicalConfigHash(t *testing.T) {
	testEnv(t)
	data := []byte(fullValidConfig)
	c, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	want, err := config.ConfigHash(c)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeRepoFetcher{responses: map[string][]byte{defaultRepo: data}}
	r := &resolver{
		Env:             func(string) string { return "" },
		FetchRepoConfig: f.FetchConfig,
	}
	s, err := r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.ConfigHash != want {
		t.Fatalf("config hash = %q, want canonical %q", s.ConfigHash, want)
	}
	if s.Server != "https://coordinator.example" {
		t.Fatalf("server = %q", s.Server)
	}
}
