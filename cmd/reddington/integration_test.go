package main

import (
	"context"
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
