package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// fakeGitea is the part of Gitea's release API that attach uses. Like Gitea, it refuses an upload whose name the release
// already holds.
type fakeGitea struct {
	mu      sync.Mutex
	nextID  int64
	assets  map[int64]string // id -> name
	content map[string]string
	token   string
}

func newFakeGitea() *fakeGitea {
	return &fakeGitea{nextID: 100, assets: map[int64]string{}, content: map[string]string{}, token: "secret"}
}

func (f *fakeGitea) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.Header.Get("Authorization") != "token "+f.token {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	const base = "/api/v1/repos/o/r/releases"
	switch {
	case r.Method == http.MethodGet && r.URL.Path == base+"/tags/v1.2.3":
		_ = json.NewEncoder(w).Encode(map[string]any{"id": 7})
	case r.Method == http.MethodGet && r.URL.Path == base+"/7/assets":
		list := []map[string]any{}
		for id, name := range f.assets {
			list = append(list, map[string]any{"id": id, "name": name})
		}
		_ = json.NewEncoder(w).Encode(list)
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, base+"/7/assets/"):
		id, err := strconv.ParseInt(strings.TrimPrefix(r.URL.Path, base+"/7/assets/"), 10, 64)
		name, ok := f.assets[id]
		if err != nil || !ok {
			http.NotFound(w, r)
			return
		}
		delete(f.assets, id)
		delete(f.content, name)
		w.WriteHeader(http.StatusNoContent)
	case r.Method == http.MethodPost && r.URL.Path == base+"/7/assets":
		name := r.URL.Query().Get("name")
		for _, held := range f.assets {
			if held == name {
				http.Error(w, "asset already exists", http.StatusConflict)
				return
			}
		}
		file, _, err := r.FormFile("attachment")
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		data, _ := io.ReadAll(file)
		f.nextID++
		f.assets[f.nextID] = name
		f.content[name] = string(data)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte("{}"))
	default:
		http.NotFound(w, r)
	}
}

func writeDist(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestAttachCanBeRerunOnAReleaseThatAlreadyHoldsTheFiles(t *testing.T) {
	fake := newFakeGitea()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	api := srv.URL + "/api/v1/repos/o/r"
	dir := writeDist(t, map[string]string{"a.zip": "zip one", "a.zip.sha256": "sum one  a.zip\n", "notes.txt": "not attached"})
	ctx := context.Background()

	if err := attach(ctx, srv.Client(), api, "secret", "v1.2.3", dir); err != nil {
		t.Fatalf("the first run: %v", err)
	}
	if len(fake.assets) != 2 || fake.content["a.zip"] != "zip one" {
		t.Fatalf("after the first run: assets %v, content %v; want the zip and its sha256 only", fake.assets, fake.content)
	}
	// A rerun with the same files, then with a changed zip (a half-finished earlier run left the old one).
	if err := attach(ctx, srv.Client(), api, "secret", "v1.2.3", dir); err != nil {
		t.Fatalf("the rerun: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.zip"), []byte("zip two"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := attach(ctx, srv.Client(), api, "secret", "v1.2.3", dir); err != nil {
		t.Fatalf("the rerun with a changed zip: %v", err)
	}
	if len(fake.assets) != 2 || fake.content["a.zip"] != "zip two" {
		t.Fatalf("after the reruns: assets %v, content %v; want one of each name and the newest bytes", fake.assets, fake.content)
	}
}

func TestAttachNeedsATokenAndFilesAndReportsARefusal(t *testing.T) {
	fake := newFakeGitea()
	srv := httptest.NewServer(fake)
	defer srv.Close()
	api := srv.URL + "/api/v1/repos/o/r"
	dir := writeDist(t, map[string]string{"a.zip": "z"})
	ctx := context.Background()
	if err := attach(ctx, srv.Client(), api, "", "v1.2.3", dir); err == nil || !strings.Contains(err.Error(), tokenEnv) {
		t.Errorf("no token: %v; want an error naming %s", err, tokenEnv)
	}
	if err := attach(ctx, srv.Client(), api, "wrong", "v1.2.3", dir); err == nil || strings.Contains(err.Error(), "wrong") {
		t.Errorf("a refused token: %v; want an error that does not echo the token", err)
	}
	if err := attach(ctx, srv.Client(), api, "secret", "v1.2.3", t.TempDir()); err == nil {
		t.Error("an empty output directory was accepted")
	}
	if err := attach(ctx, srv.Client(), api, "secret", "v9.9.9", dir); err == nil {
		t.Error("a tag with no release was accepted")
	}
}
