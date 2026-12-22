package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"fmt"
	"os"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/platform"
)

// Deterministic test-only signing keys. The public half of the first key is
// what testConfigWithPublicKey declares as the server's signing-key pin; the
// second key simulates a rotated server key.
const (
	testPinnedPublicKeyB64     = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc="
	testRotatedPublicKeyB64    = "oJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPA="
	testPinnedSigningSeedByte  = 0x11
	testRotatedSigningSeedByte = 0x22
)

func testSigningKey(seedByte byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seedByte}, ed25519.SeedSize))
}

func signManifestWithKey(t *testing.T, priv ed25519.PrivateKey, payload string) SignedManifest {
	t.Helper()
	return SignedManifest{
		Payload:   []byte(payload),
		Signature: ed25519.Sign(priv, []byte(payload)),
		PublicKey: priv.Public().(ed25519.PublicKey),
	}
}

// testConfigWithPublicKey is a complete, valid .reddington/config.toml with an
// explicit signing-key pin. It is independent of other fixtures so the pin
// tests stay meaningful when shared fixtures change.
func testConfigWithPublicKey(pin string) []byte {
	return []byte(fmt.Sprintf(`[project]
id = "body-harvest"
repo = "https://github.com/owner/project"
base_commit = "0123456789abcdef0123456789abcdef01234567"
[rom]
name = "baserom.us.z64"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]
[server]
url = "https://coordinator.example"
public_key = %q
[toolchain]
mode = "local"
compiler_dir = "tools/ido5.3_recomp"
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
[assets]
manifest = "assets.json"
[build]
command = "make verify"
verify_command = "make verify"
match_gate = "rom-sha1"
[work]
generators = ["permute"]
shard_count = 16
salt = "0123456789abcdef"
`, pin))
}

func configIdentity(t *testing.T, data []byte) (string, string) {
	t.Helper()
	c, err := config.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	id, err := config.ProjectID(c)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := config.ConfigHash(c)
	if err != nil {
		t.Fatal(err)
	}
	return id, hash
}

// runWithManifest drives the real resolver -> verifyManifest path with a repo
// config that declares the given pin and a manifest signed by signer.
func runWithManifest(t *testing.T, appName, pin string, signer ed25519.PrivateKey) error {
	t.Helper()
	testEnv(t)
	data := testConfigWithPublicKey(pin)
	projectID, configHash := configIdentity(t, data)
	repo := "https://github.com/owner/project"
	assetURL := "https://assets.example/pinned.bin"
	assetBytes := []byte("pinned asset bytes")
	assetManifest := fmt.Sprintf(`{"pinned.bin":{"url":%q,"sha256":%q,"size":%d}}`, assetURL, shaHex(assetBytes), len(assetBytes))
	payload := fmt.Sprintf(`{"project_id":%q,"config_hash":%q,"asset_manifest_url":%q}`, projectID, configHash, assetURL)
	server := "https://coordinator.example"
	a := &app{
		App: appName,
		RepoFetcher: &fakeRepoFetcher{responses: map[string][]byte{
			repo: data, assetURL: []byte(assetManifest),
		}},
		ManifestFetcher: &fakeManifestFetcher{env: signManifestWithKey(t, signer, payload)},
		AssetFetcher:    mapAssetFetcher{responses: map[string][]byte{assetURL: assetBytes}},
		LocalConfig:     &localConfig{Repo: repo, Server: server, Pinned: map[string]string{server: mustFingerprint(t, server)}},
	}
	return a.Run(context.Background(), []string{"--once"}, &bytes.Buffer{}, &bytes.Buffer{})
}

// RED: today verifyManifest trusts whatever key arrives in the signed payload,
// so a manifest signed by a different key than the one pinned in the config
// is accepted. These tests must fail until the pin is enforced.
func TestRunRejectsMismatchedServerPublicKey(t *testing.T) {
	t.Run("mismatched key", func(t *testing.T) {
		err := runWithManifest(t, "reddington-client-key-mismatch", testRotatedPublicKeyB64, testSigningKey(testPinnedSigningSeedByte))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "public key") {
			t.Fatalf("mismatched signing key accepted: %v", err)
		}
	})
	t.Run("rotated key", func(t *testing.T) {
		// The config still pins the old key; the server now signs with a new one.
		err := runWithManifest(t, "reddington-client-key-rotation", testPinnedPublicKeyB64, testSigningKey(testRotatedSigningSeedByte))
		if err == nil || !strings.Contains(strings.ToLower(err.Error()), "public key") {
			t.Fatalf("rotated signing key accepted: %v", err)
		}
	})
}

func TestVerifyManifestEnforcesPublicKeyPin(t *testing.T) {
	configHash := shaHex([]byte("config"))
	payload := fmt.Sprintf(`{"project_id":"p","config_hash":"%s","asset_manifest_url":"https://assets.example/a.json"}`, configHash)
	matching := signManifestWithKey(t, testSigningKey(testPinnedSigningSeedByte), payload)
	rotated := signManifestWithKey(t, testSigningKey(testRotatedSigningSeedByte), payload)

	tests := []struct {
		name    string
		env     SignedManifest
		pin     string
		wantErr string
	}{
		{"matching pin", matching, testPinnedPublicKeyB64, ""},
		{"unpadded base64 pin", matching, strings.TrimSuffix(testPinnedPublicKeyB64, "="), ""},
		{"absent pin keeps legacy behaviour", rotated, "", ""},
		{"mismatched pin", matching, testRotatedPublicKeyB64, "public key"},
		{"rotated signing key", rotated, testPinnedPublicKeyB64, "public key"},
		{"malformed pin", matching, "not-base64!", "base64"},
		{"wrong-length pin", matching, base64.StdEncoding.EncodeToString([]byte("short")), "want 32"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := verifyManifest(tc.env, "p", configHash, tc.pin)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("verifyManifest: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(strings.ToLower(err.Error()), tc.wantErr) {
				t.Fatalf("verifyManifest error = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

func TestRunAcceptsMatchingServerPublicKey(t *testing.T) {
	name := "reddington-client-key-match"
	if err := runWithManifest(t, name, testPinnedPublicKeyB64, testSigningKey(testPinnedSigningSeedByte)); err != nil {
		t.Fatalf("pinned run: %v", err)
	}
	id, hash := configIdentity(t, testConfigWithPublicKey(testPinnedPublicKeyB64))
	target, err := platform.AssetDir(name, id, hash, "pinned.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatalf("asset not installed from correctly signed manifest: %v", err)
	}
}

func TestResolveThreadsPublicKeyFromLooseRepoConfig(t *testing.T) {
	testEnv(t)
	data := []byte("[project]\nid = \"p\"\n[server]\nurl = \"https://coordinator.example\"\npublic_key = \"" + testPinnedPublicKeyB64 + "\"\n")
	hints := parseRepoConfigHints(data)
	if hints.ServerPublicKey != testPinnedPublicKeyB64 {
		t.Fatalf("loose hint pin = %q, want %q", hints.ServerPublicKey, testPinnedPublicKeyB64)
	}
	r := &resolver{
		Env: func(string) string { return "" },
		FetchRepoConfig: func(context.Context, string) ([]byte, error) {
			return data, nil
		},
	}
	s, err := r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.ServerPublicKey != testPinnedPublicKeyB64 {
		t.Fatalf("settings pin = %q, want %q", s.ServerPublicKey, testPinnedPublicKeyB64)
	}
}

func TestFixturesDeclareTheTestSigningKeyPin(t *testing.T) {
	derived := base64.StdEncoding.EncodeToString(testSigningKey(testPinnedSigningSeedByte).Public().(ed25519.PublicKey))
	if derived != testPinnedPublicKeyB64 {
		t.Fatalf("helper key base64 = %q, constant = %q", derived, testPinnedPublicKeyB64)
	}
	c, err := config.Parse([]byte(fullValidConfig))
	if err != nil {
		t.Fatal(err)
	}
	if c.Server.PublicKey != testPinnedPublicKeyB64 {
		t.Fatalf("shared config fixture pin = %q, helper key = %q", c.Server.PublicKey, testPinnedPublicKeyB64)
	}
}
