package main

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

// exeConfig is the x86 config fixture with the client's pinned test key and a target hash set to want.
func exeConfig(t *testing.T, want string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "internal", "config", "testdata", "widget-workshop.toml"))
	if err != nil {
		t.Fatal(err)
	}
	src := strings.Replace(string(data), `url = "https://reddington.example.org"`,
		`url = "https://reddington.example.org"`+"\n"+`public_key = "0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc="`, 1)
	src = strings.Replace(src, `sha256 = ["36eaaf6e37bbfe4a2a9400360953cbc24939e555b65ed1ecd4bae07d3c0f2f9c"]`,
		`sha256 = ["`+want+`"]`, 1)
	c, err := config.Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	if err := config.Validate(c); err != nil {
		t.Fatal(err)
	}
	if c.Target == nil || c.Target.Hashes[0] != want {
		t.Fatal("the target hash line was not replaced in the fixture")
	}
	return []byte(src)
}

// runExeClient runs the client once against an executable project whose target hash is the hash of good, with args.
func runExeClient(t *testing.T, good []byte, args ...string) (string, error) {
	t.Helper()
	testEnv(t)
	sum := sha256.Sum256(good)
	cfg := exeConfig(t, hex.EncodeToString(sum[:]))
	c, err := config.Parse(cfg)
	if err != nil {
		t.Fatal(err)
	}
	cfgHash, err := config.ConfigHash(c)
	if err != nil {
		t.Fatal(err)
	}
	repo, manifestURL, assetURL := "https://github.com/example/some-decomp", "https://assets.example/assets.json",
		"https://assets.example/tool.bin"
	payload := []byte("tiny toolchain asset")
	assetManifest := fmt.Sprintf(`{"tool.bin":{"url":"%s","sha256":"%s","size":%d}}`, assetURL, shaHex(payload), len(payload))
	env := signManifest(t, fmt.Sprintf(`{"project_id":"proj","config_hash":"%s","hash_version":2,"asset_manifest_url":"%s"}`, cfgHash, manifestURL))
	server := "https://reddington.example.org"
	a := &app{
		App:             "reddington-client-target",
		RepoFetcher:     &fakeRepoFetcher{responses: map[string][]byte{repo: cfg, manifestURL: []byte(assetManifest)}},
		ManifestFetcher: &fakeManifestFetcher{env: env},
		AssetFetcher:    mapAssetFetcher{responses: map[string][]byte{assetURL: payload}},
		LocalConfig: &localConfig{
			Repo: repo, Server: server, ProjectID: "proj", ConfigHash: cfgHash, HashVersion: 2,
			Pinned: map[string]string{server: mustFingerprint(t, server)},
		},
	}
	var out, errOut bytes.Buffer
	err = a.Run(context.Background(), append([]string{"--once"}, args...), &out, &errOut)
	return out.String() + errOut.String(), err
}

func writeFile(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestAnExecutableTargetIsVerifiedThroughTarget(t *testing.T) {
	good := []byte("contributor-owned executable bytes")
	out, err := runExeClient(t, good, "--target", writeFile(t, "WIDGET.EXE", good))
	if err != nil || !strings.Contains(out, "WIDGET.EXE: verified locally") {
		t.Fatalf("err = %v, output:\n%s", err, out)
	}
}

func TestAnExecutableOutsideTheDeclaredHashesIsRefused(t *testing.T) {
	good := []byte("contributor-owned executable bytes")
	_, err := runExeClient(t, good, "--target", writeFile(t, "WIDGET.EXE", []byte("another build")))
	if err == nil || !strings.Contains(err.Error(), "hash mismatch") {
		t.Fatalf("err = %v, want hash mismatch", err)
	}
}

func TestRomStillWorksAsAnAliasForTarget(t *testing.T) {
	good := []byte("contributor-owned executable bytes")
	out, err := runExeClient(t, good, "--rom", writeFile(t, "WIDGET.EXE", good))
	if err != nil || !strings.Contains(out, "verified locally") {
		t.Fatalf("err = %v, output:\n%s", err, out)
	}
}

func TestTargetAndRomNamingDifferentFilesIsRefused(t *testing.T) {
	var errOut bytes.Buffer
	if _, err := parseOptions([]string{"--target", "a.exe", "--rom", "b.exe"}, &errOut); err == nil {
		t.Fatal("two different files for the one target must be refused")
	}
	if opts, err := parseOptions([]string{"--target", "a.exe", "--rom", "a.exe"}, &errOut); err != nil || opts.ROM != "a.exe" {
		t.Fatalf("the same file twice is fine: %+v, %v", opts, err)
	}
}

func TestATargetNotSuppliedSaysWhichFlag(t *testing.T) {
	out, err := runExeClient(t, []byte("x"))
	if err != nil || !strings.Contains(out, "pass --target <path>") || !strings.Contains(out, "WIDGET.EXE") {
		t.Fatalf("err = %v, output:\n%s", err, out)
	}
}
