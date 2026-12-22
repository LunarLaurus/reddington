package bh

import (
	"os"
	"strings"
	"testing"
)

func readFixture(t *testing.T, rel string) string {
	t.Helper()
	data, err := os.ReadFile(rel)
	if err != nil {
		t.Fatalf("read %s: %v", rel, err)
	}
	return string(data)
}

func TestExampleConfigRecordsRealBodyHarvestFacts(t *testing.T) {
	cfg := readFixture(t, "../../../testdata/bh/config.example.toml")
	mustContain := []string{
		`repo = "https://github.com/jaytheham/body-harvest-decompilation"`,
		`base_commit = "a1f8ceaca117b1e23c7a345d1d1be3846d859c3c"`,
		`name = "baserom.us.z64"`,
		`sha256 = ["d4b2654d6d903e43454bffdf025eeb4a954d8fafefab64dc5f8cf0e6dd392a74"]`,
		`compiler_dir = "tools/ido5.3_recomp"`,
		`command = "make -j{n} VERSION=us QUIET=1"`,
		`verify_command = "make verify"`,
		`match_gate = "rom-sha1"`,
		`generators = ["permute"]`,
		`shard_count = 512`,
		`compiler_dir_sha256 = "dd80453f18d1aaf87ccd2be74e0aa4887474b146fb35e89c0140ded63d02866c"`,
	}
	for _, want := range mustContain {
		if !strings.Contains(cfg, want) {
			t.Errorf("example config is missing %q", want)
		}
	}
	// The ROM hash is now known (verified against the local dump and recorded in
	// C:/Users/example/Documents/example-project/pins.toml); the test above
	// locks that fact in. The file itself is still never bundled.
}

func TestDocsListEveryVendoredToolchainFile(t *testing.T) {
	doc := readFixture(t, "../../../docs/bodymarvest.md")
	// Exact contents of tools/ido5.3_recomp on master (GitHub contents API).
	vendored := []string{
		"acpp", "as0", "as1", "cc", "cfe", "copt", "err.english.cc",
		"ld", "strip", "ugen", "ujoin", "uld", "umerge", "uopt", "upas", "usplit",
	}
	for _, name := range vendored {
		if !strings.Contains(doc, name) {
			t.Errorf("bodymarvest.md does not document vendored file %q", name)
		}
	}
	for _, fact := range []string{
		"make verify", "sha1sum --check", "mips-linux-gnu", "splat", "asm-differ",
		"rnc_propack_source", "venv", "assets.json", "baserom.us.z64",
	} {
		if !strings.Contains(doc, fact) {
			t.Errorf("bodymarvest.md does not mention %q", fact)
		}
	}
}
