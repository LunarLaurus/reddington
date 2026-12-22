package config

import (
	"strings"
	"testing"
)

// validFixtureTOML is the single owner of the valid Body Harvest test shape.
// Every digest and the public key below are PLACEHOLDER values, not real
// upstream values. The repository URL and compiler directory are the real ones.
const validFixtureTOML = `# PLACEHOLDER HASHES: every digest and key below is synthetic, not a real upstream value.
# Repository URL and compiler directory are the real Body Harvest values.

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

func validTOML() []byte { return []byte(validFixtureTOML) }

func mustParseValid(t *testing.T) *Config {
	t.Helper()
	c, err := Parse(validTOML())
	if err != nil {
		t.Fatalf("Parse(valid fixture): %v", err)
	}
	return c
}

// mustReplace mutates exactly one occurrence of old in the shared fixture.
func mustReplace(src, old, new string) []byte {
	if !strings.Contains(src, old) {
		panic("fixture does not contain " + old)
	}
	return []byte(strings.Replace(src, old, new, 1))
}
