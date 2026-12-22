package config

import (
	"strings"
	"testing"
)

const extraROMHash = "5555555555555555555555555555555555555555555555555555555555555555"
const primaryROMHash = "1111111111111111111111111111111111111111111111111111111111111111"

func romArray(hashes ...string) string {
	quoted := make([]string, 0, len(hashes))
	for _, h := range hashes {
		quoted = append(quoted, `"`+h+`"`)
	}
	return "sha256 = [" + strings.Join(quoted, ", ") + "]"
}

func withROMHashes(src string, hashes ...string) []byte {
	return mustReplace(src, `sha256 = ["`+primaryROMHash+`"]`, romArray(hashes...))
}

func TestROMMultipleHashesParseAndValidate(t *testing.T) {
	c, err := Parse(withROMHashes(string(validTOML()), primaryROMHash, extraROMHash))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err != nil {
		t.Fatal(err)
	}
	want := []string{primaryROMHash, extraROMHash}
	got := c.ROM.AcceptedHashes()
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] {
		t.Fatalf("AcceptedHashes = %v, want %v", got, want)
	}
	// Mutating the returned slice must not change the config.
	got[0] = "tampered"
	if c.ROM.Hashes[0] != primaryROMHash {
		t.Fatal("AcceptedHashes exposed the config's backing array")
	}
}

func TestROMRequiresAtLeastOneHash(t *testing.T) {
	c, err := Parse(withROMHashes(string(validTOML())))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "at least one") {
		t.Fatalf("err = %v", err)
	}
}

func TestROMRejectsMalformedHash(t *testing.T) {
	c, err := Parse(withROMHashes(string(validTOML()), "not-a-hash"))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "rom.sha256") {
		t.Fatalf("err = %v", err)
	}
}

func TestROMRejectsDuplicateHashes(t *testing.T) {
	c, err := Parse(withROMHashes(string(validTOML()), primaryROMHash, primaryROMHash))
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Fatalf("err = %v", err)
	}
}

func TestROMHashesChangeConfigHash(t *testing.T) {
	base, err := ConfigHash(mustParseValid(t))
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(withROMHashes(string(validTOML()), primaryROMHash, extraROMHash))
	if err != nil {
		t.Fatal(err)
	}
	withExtra, err := ConfigHash(c)
	if err != nil {
		t.Fatal(err)
	}
	if base == withExtra {
		t.Fatal("adding a known-good ROM hash did not change the config hash")
	}
}
