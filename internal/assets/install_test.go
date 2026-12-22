package assets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"reddington/internal/platform"
)

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// setTestDataEnv points the platform user-data helpers at a throwaway directory.
func setTestDataEnv(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
}

func writeFile(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestSafeRefRedactsMalformedCredentialURL(t *testing.T) {
	got := safeRef("https://user:TOPSECRET@host:not-a-port/x")
	if strings.Contains(got, "TOPSECRET") {
		t.Fatalf("credential redacted badly: %q", got)
	}
}

func TestInstallVerifiesHashAndSizeThenAtomicallyInstalls(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("hello world")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	app := "reddington-assets-install"
	inst := Installer{App: app, Fetcher: HTTPFetcher{Client: srv.Client()}}
	m := AssetManifest{
		Name: "tool.bin", URL: srv.URL + "/tool.bin",
		SHA256: sha256Hex(payload), Size: int64(len(payload)),
	}
	got, err := inst.Install(context.Background(), "proj-a", "hash-1", m)
	if err != nil {
		t.Fatalf("Install: %v", err)
	}
	target, err := platform.AssetDir(app, "proj-a", "hash-1", "tool.bin")
	if err != nil {
		t.Fatal(err)
	}
	if got.Path != target {
		t.Fatalf("path %q, want %q", got.Path, target)
	}
	data, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != string(payload) || got.Size != int64(len(payload)) || got.SHA256 != sha256Hex(payload) {
		t.Fatalf("bad installation: %+v, data=%q", got, data)
	}
	// Uppercase hashes are accepted and normalised.
	m.SHA256 = strings.ToUpper(m.SHA256)
	if _, err := inst.Install(context.Background(), "proj-a", "hash-1", m); err != nil {
		t.Fatalf("uppercase hash install: %v", err)
	}
	// No temp/partial file leaked into the asset directory.
	entries, err := os.ReadDir(filepath.Dir(target))
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("asset dir has %d entries, want 1", len(entries))
	}
}

func TestInstallRejectsCorruptHashAndLeavesNoFile(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("real bytes")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	app := "reddington-assets-badhash"
	m := AssetManifest{
		Name: "x.bin", URL: srv.URL + "/x.bin",
		SHA256: sha256Hex([]byte("other bytes")), Size: int64(len(payload)),
	}
	_, err := (Installer{App: app, Fetcher: HTTPFetcher{Client: srv.Client()}}).Install(context.Background(), "p", "h", m)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "sha256") {
		t.Fatalf("expected hash error, got %v", err)
	}
	target, _ := platform.AssetDir(app, "p", "h", "x.bin")
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatalf("corrupt asset was installed or left behind: %v", err)
	}
}

func TestInstallPartialDownloadPreservesPreviousGoodAsset(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("complete payload")
	var short atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if short.Load() {
			_, _ = w.Write(payload[:5])
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	app := "reddington-assets-partial"
	inst := Installer{App: app, Fetcher: HTTPFetcher{Client: srv.Client()}}
	m := AssetManifest{Name: "x.bin", URL: srv.URL + "/x.bin", SHA256: sha256Hex(payload), Size: int64(len(payload))}
	if _, err := inst.Install(context.Background(), "p", "h", m); err != nil {
		t.Fatalf("first install: %v", err)
	}
	target, _ := platform.AssetDir(app, "p", "h", "x.bin")

	// A changed pin forces a fresh download; a truncated body must fail on
	// size and must not replace the previously installed good bytes.
	short.Store(true)
	bad := m
	bad.Size = int64(len(payload)) + 10
	if _, err := inst.Install(context.Background(), "p", "h", bad); err == nil || !strings.Contains(strings.ToLower(err.Error()), "size") {
		t.Fatalf("expected size mismatch on truncated body, got %v", err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != string(payload) {
		t.Fatalf("good asset clobbered by failed download: %q, %v", data, err)
	}

	// A bad hash pin also fails without touching the installed copy.
	short.Store(false)
	badHash := m
	badHash.SHA256 = sha256Hex([]byte("wrong"))
	if _, err := inst.Install(context.Background(), "p", "h", badHash); err == nil || !strings.Contains(strings.ToLower(err.Error()), "sha256") {
		t.Fatalf("expected hash error, got %v", err)
	}
	data, _ = os.ReadFile(target)
	if string(data) != string(payload) {
		t.Fatalf("good asset clobbered by hash mismatch: %q", data)
	}
}

func TestInstallRetriesTransientFetchFailure(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("retry me")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if calls.Add(1) == 1 {
			http.Error(w, "transient", http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	app := "reddington-assets-retry"
	inst := Installer{App: app, Fetcher: HTTPFetcher{Client: srv.Client()}, Retries: 2}
	m := AssetManifest{Name: "x.bin", URL: srv.URL + "/x.bin", SHA256: sha256Hex(payload), Size: int64(len(payload))}
	if _, err := inst.Install(context.Background(), "p", "h", m); err != nil {
		t.Fatalf("Install: %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("fetch calls = %d, want 2", calls.Load())
	}
}

type panicFetcher struct{}

func (panicFetcher) Open(context.Context, string) (io.ReadCloser, error) {
	panic("fetcher called unexpectedly")
}

func TestInstallSkipsAlreadyVerifiedAssetWithoutFetching(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("already here")
	app := "reddington-assets-skip"
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "x.bin"), payload)
	inst := Installer{App: app, Fetcher: FileFetcher{Root: root}}
	m := AssetManifest{Name: "x.bin", URL: "x.bin", SHA256: sha256Hex(payload), Size: int64(len(payload))}
	if _, err := inst.Install(context.Background(), "p", "h", m); err != nil {
		t.Fatalf("install: %v", err)
	}
	inst.Fetcher = panicFetcher{}
	if _, err := inst.Install(context.Background(), "p", "h", m); err != nil {
		t.Fatalf("second install should be offline: %v", err)
	}
}

func TestLocalFileSourceWorksOffline(t *testing.T) {
	setTestDataEnv(t)
	payload := []byte("offline asset bytes")
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "asset.bin"), payload)
	manifest := fmt.Sprintf(`{"asset.bin":{"url":"asset.bin","sha256":"%s","size":%d}}`, sha256Hex(payload), len(payload))
	writeFile(t, filepath.Join(root, "assets.json"), []byte(manifest))

	list, err := ParseManifest(mustRead(t, filepath.Join(root, "assets.json")))
	if err != nil {
		t.Fatal(err)
	}
	app := "reddington-assets-offline"
	inst := Installer{App: app, Fetcher: FileFetcher{Root: root}}
	got, err := inst.Install(context.Background(), "proj", "hash", list[0])
	if err != nil {
		t.Fatalf("offline install: %v", err)
	}
	if got.Size != int64(len(payload)) {
		t.Fatalf("size %d", got.Size)
	}
	if _, err := (FileFetcher{Root: root}).Open(context.Background(), "../outside"); err == nil {
		t.Fatal("FileFetcher allowed path escape")
	}
}

func mustRead(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCacheNamespacesAreIsolated(t *testing.T) {
	setTestDataEnv(t)
	app := "reddington-assets-isolation"
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "a.bin"), []byte("project A"))
	writeFile(t, filepath.Join(root, "b.bin"), []byte("project B"))
	inst := Installer{App: app, Fetcher: FileFetcher{Root: root}}
	for _, tc := range []struct{ project, hash, file string }{
		{"proj-a", "hash-1", "a.bin"},
		{"proj-b", "hash-2", "b.bin"},
	} {
		payload := mustRead(t, filepath.Join(root, tc.file))
		m := AssetManifest{Name: "shared.bin", URL: tc.file, SHA256: sha256Hex(payload), Size: int64(len(payload))}
		if _, err := inst.Install(context.Background(), tc.project, tc.hash, m); err != nil {
			t.Fatalf("install %s: %v", tc.project, err)
		}
	}
	for _, tc := range []struct{ project, hash, content string }{
		{"proj-a", "hash-1", "project A"},
		{"proj-b", "hash-2", "project B"},
	} {
		assets, err := List(app, tc.project, tc.hash)
		if err != nil {
			t.Fatal(err)
		}
		if len(assets) != 1 || assets[0].Name != "shared.bin" {
			t.Fatalf("%s/%s: %+v", tc.project, tc.hash, assets)
		}
		target, _ := platform.AssetDir(app, tc.project, tc.hash, "shared.bin")
		data, _ := os.ReadFile(target)
		if string(data) != tc.content {
			t.Fatalf("%s/%s: cross-project content %q", tc.project, tc.hash, data)
		}
	}
	// A different config hash in the same project is a different namespace.
	empty, err := List(app, "proj-a", "hash-9")
	if err != nil || len(empty) != 0 {
		t.Fatalf("empty namespace: %+v, %v", empty, err)
	}
}

func TestListIgnoresTemporaryFiles(t *testing.T) {
	setTestDataEnv(t)
	app := "reddington-assets-list"
	root := t.TempDir()
	writeFile(t, filepath.Join(root, "x.bin"), []byte("data"))
	payload := mustRead(t, filepath.Join(root, "x.bin"))
	inst := Installer{App: app, Fetcher: FileFetcher{Root: root}}
	dir, _ := platform.AssetDir(app, "p", "h", "x.bin")
	writeFile(t, filepath.Join(filepath.Dir(dir), ".reddington-tmp-leftover"), []byte("junk"))
	if _, err := inst.Install(context.Background(), "p", "h", AssetManifest{Name: "x.bin", URL: "x.bin", SHA256: sha256Hex(payload), Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	got, err := List(app, "p", "h")
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].Size != int64(len(payload)) || got[0].SHA256 != sha256Hex(payload) {
		t.Fatalf("List: %+v", got)
	}
}
