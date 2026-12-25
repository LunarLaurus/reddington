package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
)

func TestTheRunDataOfAManifestIsItsBaseAndListDigests(t *testing.T) {
	m := Manifest{BaseCommit: "b", FunctionsSHA256: "f", OpenSHA256: "o", SymbolsSHA256: "s"}
	if got := m.RunData(); got != (RunData{BaseCommit: "b", Functions: "f", Open: "o", Symbols: "s"}) {
		t.Fatalf("RunData = %+v", got)
	}
	d := m.RunData()
	if d.Digest(ListFunctions) != "f" || d.Digest(ListOpen) != "o" || d.Digest(ListSymbols) != "s" || d.Digest("other") != "" {
		t.Fatalf("digests of %+v", d)
	}
}

func TestCheckListAcceptsOnlyTheServedDigest(t *testing.T) {
	raw := []byte("[[function]]\n")
	sum := sha256.Sum256(raw)
	digest := hex.EncodeToString(sum[:])
	base := strings.Repeat("a", 40)
	d := RunData{BaseCommit: base, Functions: strings.ToUpper(digest)}
	if err := d.CheckList(ListFunctions, "functions.toml", raw); err != nil {
		t.Fatalf("the served list was refused: %v", err)
	}
	err := d.CheckList(ListFunctions, "functions.toml", []byte("changed\n"))
	if err == nil {
		t.Fatal("a list that is not the served one was accepted")
	}
	for _, want := range []string{"functions.toml", digest, base, "the function list (work.functions)", "check out that commit"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %q: %v", want, err)
		}
	}
	// No served digest: refused, never accepted unchecked.
	err = d.CheckList(ListOpen, "open.toml", raw)
	if err == nil || !strings.Contains(err.Error(), "serves no SHA-256 for the open list (work.open)") || !strings.Contains(err.Error(), base) {
		t.Fatalf("a list with no served digest: %v", err)
	}
	if err := (RunData{}).CheckList(ListSymbols, "symbols.toml", raw); err == nil || !strings.Contains(err.Error(), "(none served)") {
		t.Fatalf("no run data at all: %v", err)
	}
}
