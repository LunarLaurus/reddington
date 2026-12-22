package protocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestManifestAndResultCarryCompilerID(t *testing.T) {
	m := Manifest{
		ProjectID: "p", ConfigHash: strings.Repeat("a", 64),
		BaseCommit: strings.Repeat("b", 40), CompilerID: "ido5.3-recomp",
	}
	b, err := CanonicalJSON(m)
	if err != nil {
		t.Fatalf("CanonicalJSON(manifest): %v", err)
	}
	if !strings.Contains(string(b), `"compiler_id":"ido5.3-recomp"`) {
		t.Fatalf("manifest canonical JSON lacks compiler_id: %s", b)
	}
	var round Manifest
	if err := json.Unmarshal(b, &round); err != nil {
		t.Fatalf("unmarshal manifest: %v", err)
	}
	if round.CompilerID != "ido5.3-recomp" {
		t.Fatalf("round-tripped CompilerID = %q", round.CompilerID)
	}

	r := ResultRow{Key: "k", CompilerID: "ido5.3-recomp", ToolchainHash: strings.Repeat("c", 64)}
	rb, err := CanonicalJSON(r)
	if err != nil {
		t.Fatalf("CanonicalJSON(row): %v", err)
	}
	if !strings.Contains(string(rb), `"compiler_id":"ido5.3-recomp"`) {
		t.Fatalf("result row canonical JSON lacks compiler_id: %s", rb)
	}
}
