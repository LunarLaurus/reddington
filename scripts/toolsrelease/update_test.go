package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/releasesign"
	"reddington/internal/selfupdate"
)

// TestABuiltReleaseUpdatesAnOlderBinary takes a release the way it is made (this command's build and draft, signed with
// a throwaway key), serves it as GitHub does, and lets the updater install it with its default smoke test. The names
// the release uses and the names the updater asks for are therefore the same, the new binary passes the smoke test, and
// it knows its version under its own name and under a tool's.
func TestABuiltReleaseUpdatesAnOlderBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the release binaries")
	}
	dist := t.TempDir()
	const tag = "v99.0.0"
	sums, err := buildAll("../..", dist, tag)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeDraft(dist, "99.0.0", tag, sums); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(filepath.Join(dist, draftName))
	if err != nil {
		t.Fatal(err)
	}
	var unsigned releasesign.ToolsRelease
	if err := json.Unmarshal(raw, &unsigned); err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	prepared, err := releasesign.PrepareToolsRelease(unsigned, pub)
	if err != nil {
		t.Fatal(err)
	}
	data, sig, err := releasesign.SignToolsRelease(priv, prepared)
	if err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string][]byte{releaseName(tag): data, signatureName(tag): releasesign.EncodeSignature(sig)} {
		if err := os.WriteFile(filepath.Join(dist, name), content, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := publishFiles(dist, tag)
	if err != nil {
		t.Fatal(err)
	}
	// The zip of signature stores is a file of the signed list, and an update installs with it on the release.
	packed, err := os.ReadFile(filepath.Join(dist, storesName(tag))) //nolint:gosec // G304: a file the test built
	if err != nil {
		t.Fatal(err)
	}
	if err := releasesign.CheckToolsFile(prepared, storesName(tag), sha256.Sum256(packed)); err != nil {
		t.Fatal(err)
	}
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, ok := strings.CutPrefix(r.URL.Path, "/dl/"); ok {
			http.ServeFile(w, r, filepath.Join(dist, filepath.Base(name)))
			return
		}
		var assets []map[string]string
		for _, f := range files {
			name := filepath.Base(f)
			assets = append(assets, map[string]string{"name": name, "browser_download_url": srv.URL + "/dl/" + name})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tag_name": tag, "assets": assets})
	}))
	defer srv.Close()
	suffix := ""
	if runtime.GOOS == "windows" {
		suffix = ".exe"
	}
	exe := filepath.Join(t.TempDir(), "reddington-x86gate"+suffix)
	if err := os.WriteFile(exe, []byte("old"), 0o755); err != nil { //nolint:gosec // G306: a fixture binary
		t.Fatal(err)
	}

	res, err := selfupdate.Update(context.Background(), selfupdate.Config{
		GitHub: true, Owner: "o", Repo: "r", APIBase: srv.URL, BinaryName: "reddington", VersionedAssets: true,
		CurrentVersion: "v1.0.0", ReleaseKey: pub, ExePath: exe,
	})
	if err != nil || !res.Installed {
		t.Fatalf("installed %v, err %v", res.Installed, err)
	}
	for args, want := range map[string]string{
		"--version":   "reddington-x86gate v99.0.0\n",
		"help stitch": "reddington-x86gate stitch",
	} {
		out, err := exec.Command(exe, strings.Fields(args)...).Output() //nolint:gosec // G204: the binary built above
		if err != nil || !strings.Contains(string(out), want) {
			t.Errorf("%s: %v, out %q, want %q", args, err, out, want)
		}
	}
}
