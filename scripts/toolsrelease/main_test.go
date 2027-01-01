package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

const testToken = "test-token-not-a-real-secret"

func TestCheckTagWantsVersionTagsThatMatchTheVersionFile(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "VERSION"), []byte("0.88.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if v, err := checkTag(root, "v0.88.0"); err != nil || v != "0.88.0" {
		t.Fatalf("v0.88.0: %q, %v", v, err)
	}
	for _, tag := range []string{"", "0.88.0", "v0.88", "v0.88.0-rc.1", "v01.2.3", "v0.88.1", "latest"} {
		if _, err := checkTag(root, tag); err == nil {
			t.Errorf("%q was accepted", tag)
		}
	}
	if _, err := checkTag(t.TempDir(), "v0.88.0"); err == nil {
		t.Error("no VERSION file: accepted")
	}
}

func TestTheNamesOfAReleaseAreFixed(t *testing.T) {
	var names []string
	for _, tg := range targets {
		names = append(names, assetName("v0.88.0", tg))
	}
	want := "reddington-v0.88.0-linux-amd64 reddington-v0.88.0-darwin-arm64 reddington-v0.88.0-windows-amd64.exe"
	if strings.Join(names, " ") != want || releaseName("v0.88.0") != "reddington-v0.88.0-release.json" ||
		signatureName("v0.88.0") != "reddington-v0.88.0-release.json.sig" {
		t.Fatalf("names: %v %s %s", names, releaseName("v0.88.0"), signatureName("v0.88.0"))
	}
}

// A build of one target twice gives the same bytes, a checksum file in sha256sum form, and a draft that names the binary.
func TestBuildIsReproducibleAndWritesTheChecksumAndTheDraft(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the command twice")
	}
	saved := targets
	targets = []target{{"linux", "amd64", ""}}
	t.Cleanup(func() { targets = saved })
	out := t.TempDir()
	var stdout, stderr bytes.Buffer
	code := run([]string{"build", "--root", "../..", "--out", out, "--tag", "v" + versionOfRepo(t), "--twice"}, &stdout, &stderr)
	if code != 0 || !strings.Contains(stdout.String(), "reproducible: a second build gave the same bytes for every file") {
		t.Fatalf("build: exit %d\n%s\n%s", code, stdout.String(), stderr.String())
	}
	name := assetName("v"+versionOfRepo(t), target{"linux", "amd64", ""})
	sum, err := fileSHA256(filepath.Join(out, name))
	if err != nil {
		t.Fatal(err)
	}
	line, err := os.ReadFile(filepath.Join(out, name+".sha256")) //nolint:gosec // G304: a file the test built
	if err != nil || string(line) != sum+"  "+name+"\n" {
		t.Fatalf("checksum file: %q, %v", line, err)
	}
	var d draft
	data, err := os.ReadFile(filepath.Join(out, draftName)) //nolint:gosec // G304: a file the test built
	if err != nil || json.Unmarshal(data, &d) != nil || d.Version != versionOfRepo(t) || len(d.Files) != 2 || d.Files[1].Name != storesName("v"+versionOfRepo(t)) || d.Files[0].Name != name || d.Files[0].SHA256 != sum {
		t.Fatalf("draft: %s, %v", data, err)
	}
}

func TestTheZipOfStoresHoldsThemAtTheirPathsAndWantsOne(t *testing.T) {
	root := t.TempDir()
	out := filepath.Join(t.TempDir(), "s.zip")
	if err := zipStores(root, out); err == nil || !strings.Contains(err.Error(), "no signature store") {
		t.Fatalf("no store: %v", err)
	}
	for _, p := range []string{"signatures/b/x.lib.sig.gz", "signatures/a/y.lib.sig.gz", "signatures/README.md"} {
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := zipStores(root, out); err != nil {
		t.Fatal(err)
	}
	r, err := zip.OpenReader(out)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = r.Close() }()
	var names []string
	for _, f := range r.File {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, " "); got != "signatures/a/y.lib.sig.gz signatures/b/x.lib.sig.gz" {
		t.Fatalf("entries: %s", got)
	}
}

func versionOfRepo(t *testing.T) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "VERSION"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(data))
}

// fakeGitHub is the part of the GitHub API this command uses, and a log of what was asked of it.
type fakeGitHub struct {
	mu         sync.Mutex
	server     *httptest.Server
	log        []string
	existing   *ghRelease // the release GET answers with, or none
	failUpload string     // a file name whose upload is refused
	badAuth    bool
	uploads    map[string]string
}

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{uploads: map[string]string{}}
	f.server = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.server.Close)
	return f
}

func (f *fakeGitHub) handle(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "Bearer "+testToken {
		f.badAuth = true
	}
	body, _ := io.ReadAll(r.Body)
	if strings.Contains(string(body), testToken) || strings.Contains(r.URL.String(), testToken) {
		f.badAuth = true
	}
	f.log = append(f.log, r.Method+" "+r.URL.Path)
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/o/r/releases/tags/"):
		if f.existing == nil {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(f.existing)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/repos/o/r/releases/"):
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && r.URL.Path == "/repos/o/r/releases":
		w.WriteHeader(http.StatusCreated)
		_, _ = fmt.Fprintf(w, `{"id":77,"draft":true,"upload_url":"%s/uploads/o/r/releases/77/assets{?name,label}"}`, f.server.URL)
	case r.Method == http.MethodPost && r.URL.Path == "/uploads/o/r/releases/77/assets":
		name := r.URL.Query().Get("name")
		if name == f.failUpload {
			http.Error(w, "refused", http.StatusUnprocessableEntity)
			return
		}
		f.uploads[name] = string(body)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{}`))
	case r.Method == http.MethodPatch && r.URL.Path == "/repos/o/r/releases/77":
		_, _ = w.Write([]byte(`{"id":77,"draft":false}`))
	default:
		http.Error(w, "unexpected", http.StatusTeapot)
	}
}

func releaseFolder(t *testing.T, tag string) ([]string, string) {
	t.Helper()
	dir := t.TempDir()
	var names []string
	for _, tg := range targets {
		names = append(names, assetName(tag, tg), assetName(tag, tg)+".sha256")
	}
	names = append(names, storesName(tag), storesName(tag)+".sha256", releaseName(tag), signatureName(tag))
	for _, n := range names {
		if err := os.WriteFile(filepath.Join(dir, n), []byte("content of "+n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	files, err := publishFiles(dir, tag)
	if err != nil {
		t.Fatal(err)
	}
	return files, dir
}

func (f *fakeGitHub) client() *client {
	return &client{api: f.server.URL, repo: "o/r", token: testToken, http: f.server.Client()}
}

func TestPublishCreatesADraftUploadsEveryFileAndOnlyThenPublishes(t *testing.T) {
	f := newFakeGitHub(t)
	files, _ := releaseFolder(t, "v0.88.0")
	msg, err := f.client().publish(t.Context(), "v0.88.0", files)
	if err != nil || msg != "published release v0.88.0 with 10 files" {
		t.Fatalf("publish: %q, %v", msg, err)
	}
	if len(f.uploads) != 10 || f.uploads["reddington-v0.88.0-release.json.sig"] != "content of reddington-v0.88.0-release.json.sig" {
		t.Fatalf("uploads: %v", f.uploads)
	}
	log := strings.Join(f.log, "\n")
	if !strings.HasPrefix(log, "GET /repos/o/r/releases/tags/v0.88.0\nPOST /repos/o/r/releases\nPOST /uploads/") ||
		!strings.HasSuffix(log, "PATCH /repos/o/r/releases/77") || strings.Count(log, "PATCH") != 1 {
		t.Fatalf("log:\n%s", log)
	}
	if f.badAuth {
		t.Fatal("a request lacked the token header, or the token appeared in a URL or a body")
	}
}

func TestAReleaseThatIsAlreadyPublishedIsLeftAloneOrRefused(t *testing.T) {
	files, _ := releaseFolder(t, "v0.88.0")
	f := newFakeGitHub(t)
	f.existing = &ghRelease{ID: 5}
	for _, p := range files {
		f.existing.Assets = append(f.existing.Assets, ghAsset{Name: filepath.Base(p)})
	}
	msg, err := f.client().publish(t.Context(), "v0.88.0", files)
	if err != nil || !strings.Contains(msg, "already published with these 10 files; nothing was uploaded") || len(f.log) != 1 {
		t.Fatalf("same files: %q, %v, log %v", msg, err, f.log)
	}
	f.existing.Assets = f.existing.Assets[:3]
	if _, err := f.client().publish(t.Context(), "v0.88.0", files); err == nil || !strings.Contains(err.Error(), "never changed") {
		t.Fatalf("other files: %v", err)
	}
	for _, line := range f.log {
		if strings.HasPrefix(line, "POST") || strings.HasPrefix(line, "PATCH") || strings.HasPrefix(line, "DELETE") {
			t.Fatalf("a published release was touched: %v", f.log)
		}
	}
}

func TestADraftOfAFailedRunIsReplacedAndAFailedUploadNeverPublishes(t *testing.T) {
	files, _ := releaseFolder(t, "v0.88.0")
	f := newFakeGitHub(t)
	f.existing = &ghRelease{ID: 5, Draft: true, Assets: []ghAsset{{Name: "reddington-v0.88.0-linux-amd64"}}}
	f.failUpload = "reddington-v0.88.0-release.json"
	_, err := f.client().publish(t.Context(), "v0.88.0", files)
	if err == nil || !strings.Contains(err.Error(), "upload reddington-v0.88.0-release.json: HTTP 422") {
		t.Fatalf("a refused upload: %v", err)
	}
	log := strings.Join(f.log, "\n")
	if !strings.Contains(log, "DELETE /repos/o/r/releases/5") || strings.Contains(log, "PATCH") {
		t.Fatalf("log:\n%s", log)
	}
}

func TestTheTokenNeverReachesAMessage(t *testing.T) {
	c := &client{api: "http://127.0.0.1:1", repo: "o/r", token: testToken, http: &http.Client{}}
	_, err := c.publish(t.Context(), "v0.88.0", nil)
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Fatalf("error: %v", err)
	}
	if got := c.fail("what", 500, []byte("body with "+testToken)); strings.Contains(got.Error(), testToken) || !strings.Contains(got.Error(), "***") {
		t.Fatalf("fail: %v", got)
	}
}

func TestPublishRefusesAFolderThatLacksAFileAndNeedsATokenAndATag(t *testing.T) {
	_, dir := releaseFolder(t, "v0.88.0")
	if err := os.Remove(filepath.Join(dir, signatureName("v0.88.0"))); err != nil {
		t.Fatal(err)
	}
	if _, err := publishFiles(dir, "v0.88.0"); err == nil || !strings.Contains(err.Error(), "release.json.sig is missing") {
		t.Fatalf("a missing signature: %v", err)
	}
	var stdout, stderr bytes.Buffer
	t.Setenv("TOOLSRELEASE_TEST_TOKEN", "")
	if code := run([]string{"publish", "--tag", "v0.88.0", "--repo", "o/r", "--dir", dir, "--token-env", "TOOLSRELEASE_TEST_TOKEN"}, &stdout, &stderr); code != 2 ||
		!strings.Contains(stderr.String(), "TOOLSRELEASE_TEST_TOKEN is empty") {
		t.Fatalf("no token: exit %d, %q", code, stderr.String())
	}
	if code := run([]string{"publish", "--tag", "latest", "--repo", "o/r"}, &stdout, &stderr); code != 2 {
		t.Fatalf("bad tag: exit %d", code)
	}
	if code := run(nil, &stdout, &stderr); code != 2 {
		t.Fatalf("no command: exit %d", code)
	}
}
