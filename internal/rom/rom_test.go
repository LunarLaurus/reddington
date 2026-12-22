package rom

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeROM(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "baserom.us.z64")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func hashOf(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func TestVerifyAcceptsAnyDeclaredHash(t *testing.T) {
	data := []byte("not a real rom, just deterministic bytes")
	path := writeROM(t, data)
	got, err := Verify(path, Declaration{
		Name:   "baserom.us.z64",
		Hashes: []string{strings.Repeat("0", 64), hashOf(data)},
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.SHA256 != hashOf(data) || got.Size != int64(len(data)) {
		t.Fatalf("resolution = %+v", got)
	}
	if got.Name != "baserom.us.z64" {
		t.Fatalf("name = %q", got.Name)
	}
}

func TestVerifyRejectsROMOutsideDeclaredSet(t *testing.T) {
	path := writeROM(t, []byte("original"))
	_, err := Verify(path, Declaration{
		Name:   "baserom.us.z64",
		Hashes: []string{hashOf([]byte("different")), hashOf([]byte("also-different"))},
	})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "mismatch") {
		t.Fatalf("err = %v, want hash mismatch", err)
	}
}

func TestVerifyRejectsMissingFile(t *testing.T) {
	decl := Declaration{Name: "baserom.us.z64", Hashes: []string{strings.Repeat("a", 64)}}
	if _, err := Verify(filepath.Join(t.TempDir(), "absent.z64"), decl); err == nil {
		t.Fatal("missing ROM accepted")
	}
}

func TestVerifyRejectsDirectory(t *testing.T) {
	decl := Declaration{Name: "baserom.us.z64", Hashes: []string{strings.Repeat("a", 64)}}
	if _, err := Verify(t.TempDir(), decl); err == nil {
		t.Fatal("directory accepted as ROM")
	}
}

func TestVerifyRejectsInvalidDeclaration(t *testing.T) {
	path := writeROM(t, []byte("x"))
	for name, decl := range map[string]Declaration{
		"empty name":    {Hashes: []string{strings.Repeat("a", 64)}},
		"no hashes":     {Name: "r.z64"},
		"short hash":    {Name: "r.z64", Hashes: []string{"abc"}},
		"uppercase":     {Name: "r.z64", Hashes: []string{strings.ToUpper(strings.Repeat("a", 64))}},
		"one bad entry": {Name: "r.z64", Hashes: []string{strings.Repeat("a", 64), "not-a-hash"}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := Verify(path, decl); err == nil {
				t.Fatal("invalid declaration accepted")
			}
		})
	}
}

func TestRecordStoresFingerprintOnly(t *testing.T) {
	data := []byte("contributor-owned rom bytes")
	path := writeROM(t, data)
	res, err := Verify(path, Declaration{Name: "baserom.us.z64", Hashes: []string{hashOf(data)}})
	if err != nil {
		t.Fatal(err)
	}
	recordPath := filepath.Join(t.TempDir(), "rom.json")
	if err := Save(recordPath, res); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if loaded != res {
		t.Fatalf("round trip = %+v, want %+v", loaded, res)
	}
	written, err := os.ReadFile(recordPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(written), string(data)) {
		t.Fatal("ROM bytes leaked into record")
	}
}

func TestLoadRejectsMalformedRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rom.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("malformed record accepted")
	}
}

func TestLoadMissingRecordIsEmpty(t *testing.T) {
	res, err := Load(filepath.Join(t.TempDir(), "absent.json"))
	if err != nil {
		t.Fatal(err)
	}
	if res.Path != "" || res.SHA256 != "" {
		t.Fatalf("expected empty resolution, got %+v", res)
	}
}
