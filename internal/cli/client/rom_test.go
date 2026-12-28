package client

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
)

func romConfig(t *testing.T, romHash string) []byte {
	t.Helper()
	src := strings.Replace(fullValidConfig,
		`sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]`,
		`sha256 = ["`+romHash+`", "`+strings.Repeat("a", 64)+`"]`, 1)
	if src == fullValidConfig {
		t.Fatal("ROM hash line not found in fixture")
	}
	c, err := config.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	return []byte(src)
}

func romFixture(t *testing.T) (cfg []byte, cfgHash, repo, manifestURL, assetURL string, payload []byte) {
	t.Helper()
	romData := []byte("contributor-owned rom bytes")
	sum := sha256.Sum256(romData)
	cfg = romConfig(t, hex.EncodeToString(sum[:]))
	c, err := config.Parse(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgHash, err = config.ConfigHash(c)
	if err != nil {
		t.Fatal(err)
	}
	repo = "https://github.com/jaytheham/body-harvest-decompilation"
	manifestURL = "https://assets.example/assets.json"
	assetURL = "https://assets.example/tool.bin"
	payload = []byte("tiny toolchain asset")
	return
}

func TestClientAcceptsROMMatchingDeclaredHash(t *testing.T) {
	testEnv(t)
	name := "reddington-client-rom-ok"
	cfg, cfgHash, repo, manifestURL, assetURL, payload := romFixture(t)
	romPath := filepath.Join(t.TempDir(), "baserom.us.z64")
	if err := os.WriteFile(romPath, []byte("contributor-owned rom bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	assetManifest := fmt.Sprintf(`{"tool.bin":{"url":"%s","sha256":"%s","size":%d}}`, assetURL, shaHex(payload), len(payload))
	repoFetcher := &fakeRepoFetcher{responses: map[string][]byte{repo: cfg, manifestURL: []byte(assetManifest)}}
	env := signManifest(t, fmt.Sprintf(`{"project_id":"proj","config_hash":"%s","hash_version":2,"asset_manifest_url":"%s"}`, cfgHash, manifestURL))
	server := "https://coordinator.example"
	a := &app{
		App: name, RepoFetcher: repoFetcher, ManifestFetcher: &fakeManifestFetcher{env: env},
		AssetFetcher: mapAssetFetcher{responses: map[string][]byte{assetURL: payload}},
		LocalConfig: &localConfig{
			Repo: repo, Server: server, ProjectID: "proj", ConfigHash: cfgHash, HashVersion: 2,
			Pinned: map[string]string{server: mustFingerprint(t, server)},
		},
	}
	var out, errOut bytes.Buffer
	if err := a.Run(context.Background(), []string{"--once", "--rom", romPath}, &out, &errOut); err != nil {
		t.Fatalf("run: %v\n%s\n%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "verified locally") {
		t.Fatalf("ROM verification not reported: %s", out.String())
	}
}

func TestClientRejectsROMOutsideDeclaredHashSet(t *testing.T) {
	testEnv(t)
	name := "reddington-client-rom-bad"
	cfg, cfgHash, repo, manifestURL, assetURL, payload := romFixture(t)
	romPath := filepath.Join(t.TempDir(), "baserom.us.z64")
	if err := os.WriteFile(romPath, []byte("tampered rom"), 0o600); err != nil {
		t.Fatal(err)
	}
	assetManifest := fmt.Sprintf(`{"tool.bin":{"url":"%s","sha256":"%s","size":%d}}`, assetURL, shaHex(payload), len(payload))
	repoFetcher := &fakeRepoFetcher{responses: map[string][]byte{repo: cfg, manifestURL: []byte(assetManifest)}}
	env := signManifest(t, fmt.Sprintf(`{"project_id":"proj","config_hash":"%s","hash_version":2,"asset_manifest_url":"%s"}`, cfgHash, manifestURL))
	server := "https://coordinator.example"
	a := &app{
		App: name, RepoFetcher: repoFetcher, ManifestFetcher: &fakeManifestFetcher{env: env},
		AssetFetcher: mapAssetFetcher{responses: map[string][]byte{assetURL: payload}},
		LocalConfig: &localConfig{
			Repo: repo, Server: server, ProjectID: "proj", ConfigHash: cfgHash, HashVersion: 2,
			Pinned: map[string]string{server: mustFingerprint(t, server)},
		},
	}
	err := a.Run(context.Background(), []string{"--once", "--rom", romPath}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("err = %v, want hash mismatch", err)
	}
}
