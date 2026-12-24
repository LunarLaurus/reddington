package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// keygen writes a new Ed25519 seed to a file only the owner can read, and prints only the public half, which the
// operator registers with the server as the project's public_key (or verifier_public_key).
func TestKeygenWritesTheSeedAndPrintsOnlyThePublicKey(t *testing.T) {
	path := filepath.Join(t.TempDir(), "keys", "submission.seed")
	var out, errw bytes.Buffer
	a := &app{Env: func(string) string { return "" }}
	if err := a.Run(context.Background(), []string{"keygen", "--seed-file", path}, &out, &errw); err != nil {
		t.Fatalf("keygen: %v (%s)", err, errw.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("the seed file does not hold a base64 %d-byte seed: %v", ed25519.SeedSize, err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("seed file mode %v, want 0600", info.Mode().Perm())
		}
	}
	pub := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	want := "public_key: " + base64.StdEncoding.EncodeToString(pub) + "\n"
	if out.String() != want {
		t.Errorf("stdout = %q, want %q", out.String(), want)
	}
	if strings.Contains(out.String()+errw.String(), strings.TrimSpace(string(raw))) {
		t.Error("the seed was printed")
	}
}

// An existing seed file is never replaced: a registered public key would stop matching the seed the workers hold.
func TestKeygenRefusesToReplaceASeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "submission.seed")
	if err := os.WriteFile(path, []byte("keep me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	a := &app{Env: func(string) string { return "" }}
	if err := a.Run(context.Background(), []string{"keygen", "--seed-file", path}, &out, &errw); err == nil {
		t.Fatal("keygen replaced an existing seed file")
	}
	if raw, _ := os.ReadFile(path); string(raw) != "keep me\n" {
		t.Errorf("the existing seed file changed: %q", raw)
	}
	if out.Len() != 0 {
		t.Errorf("a refused keygen printed %q", out.String())
	}
}

// Without a file to write, keygen refuses: a seed printed to a terminal or a log is a leaked seed.
func TestKeygenNeedsASeedFile(t *testing.T) {
	var out, errw bytes.Buffer
	a := &app{Env: func(string) string { return "" }}
	if err := a.Run(context.Background(), []string{"keygen"}, &out, &errw); err == nil {
		t.Fatal("keygen ran without --seed-file")
	}
	if !strings.Contains(errw.String(), "--seed-file") {
		t.Errorf("the error does not name --seed-file: %q", errw.String())
	}
}
