package config

import "testing"

func TestParseCompilerID(t *testing.T) {
	data := mustReplace(validFixtureTOML,
		`compiler_dir = "tools/ido5.3_recomp"`,
		"compiler_id = \"ido5.3-recomp\"\n"+`compiler_dir = "tools/ido5.3_recomp"`)
	c, err := Parse(data)
	if err != nil {
		t.Fatalf("Parse with compiler_id: %v", err)
	}
	if c.Toolchain.CompilerID != "ido5.3-recomp" {
		t.Fatalf("Toolchain.CompilerID = %q, want ido5.3-recomp", c.Toolchain.CompilerID)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("Validate config with compiler_id: %v", err)
	}
}

func TestCanonicalHashChangesWithCompilerID(t *testing.T) {
	base := mustParseValid(t)
	h1, err := ConfigHash(base)
	if err != nil {
		t.Fatalf("ConfigHash(base): %v", err)
	}
	other := mustParseValid(t)
	other.Toolchain.CompilerID = "another-compiler"
	h2, err := ConfigHash(other)
	if err != nil {
		t.Fatalf("ConfigHash(other): %v", err)
	}
	if h1 == h2 {
		t.Fatalf("config hash must change with compiler_id: got %s for both", h1)
	}
}
