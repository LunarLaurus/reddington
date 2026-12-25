package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/projectcheck"
	"reddington/internal/projectcheck/projecttest"
	"reddington/internal/server"
)

// serverConfig writes a complete project checkout (config, function list, open list) and returns a server config that
// registers it (and a second project that names no config file).
func serverConfig(t *testing.T, hashOverride string) server.Config {
	t.Helper()
	cfgPath := projectcheck.ConfigPath(projecttest.Write(t, ""))
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := config.ConfigHash(cfg)
	if hashOverride != "" {
		hash = hashOverride
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	key := base64.StdEncoding.EncodeToString(pub)
	return server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(),
		Projects: []server.ProjectConfig{
			{ProjectID: "test-project", ConfigHash: hash, HashVersion: 2, Repo: cfg.Project.Repo, BaseCommit: strings.Repeat("0", 40), PublicKey: key, ConfigPath: cfgPath},
			{ProjectID: "no-kit", ConfigHash: strings.Repeat("c", 64), HashVersion: 2, Repo: "https://github.com/example/x", BaseCommit: strings.Repeat("d", 40), PublicKey: key},
		},
	}
}

func fetch(h http.Handler, target string) *httptest.ResponseRecorder {
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

func TestTheServerServesTheKitOfAProjectThatNamesItsConfig(t *testing.T) {
	srv, err := newServer(serverConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	page := fetch(h, "/agents.md?project=test-project")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "# Contribute to test-project") {
		t.Fatalf("GET /agents.md = %d %q", page.Code, page.Body.String())
	}
	if v := fetch(h, "/kit/version?project=test-project"); v.Code != http.StatusOK || !strings.Contains(v.Body.String(), `"version"`) {
		t.Fatalf("GET /kit/version = %d %q", v.Code, v.Body.String())
	}
}

func TestAProjectWithoutAConfigPathHasNoKit(t *testing.T) {
	srv, err := newServer(serverConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{"/agents.md?project=no-kit", "/kit/version?project=no-kit", "/agents.md?project=unknown"} {
		if rec := fetch(srv.Handler(), target); rec.Code != http.StatusNotFound {
			t.Errorf("GET %s = %d, want 404", target, rec.Code)
		}
	}
}

func TestTheServerRefusesAConfigThatIsNotTheRegisteredOne(t *testing.T) {
	if _, err := newServer(serverConfig(t, strings.Repeat("e", 64))); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("a config with another hash: %v", err)
	}
	cfg := serverConfig(t, "")
	cfg.Projects[0].ConfigPath = filepath.Join(t.TempDir(), "gone.toml")
	if _, err := newServer(cfg); err == nil {
		t.Fatal("a missing config file was accepted")
	}
}

func TestTheServerRefusesAProjectWhoseFilesFailTheProjectCheck(t *testing.T) {
	for name, remove := range map[string]string{"function list": "functions.toml", "open list": "open.toml"} {
		cfg := serverConfig(t, "")
		if err := os.Remove(filepath.Join(filepath.Dir(cfg.Projects[0].ConfigPath), remove)); err != nil {
			t.Fatal(err)
		}
		if _, err := newServer(cfg); err == nil || !strings.Contains(err.Error(), "projectcheck") {
			t.Fatalf("a project with no %s: %v", name, err)
		}
	}
	cfg := serverConfig(t, "")
	list := filepath.Join(filepath.Dir(cfg.Projects[0].ConfigPath), "open.toml")
	if err := os.WriteFile(list, []byte("not toml [\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newServer(cfg); err == nil || !strings.Contains(err.Error(), "projectcheck") || !strings.Contains(err.Error(), "work.open") {
		t.Fatalf("a list that does not parse: %v", err)
	}
}

func TestTheFunctionViewsAreWired(t *testing.T) {
	srv, err := newServer(serverConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	// The endpoints exist (an unknown project is a JSON error, not the router's plain 404 page) ...
	for _, target := range []string{"/bands?project=nobody", "/packet?project=nobody&function=fn_a"} {
		rec := fetch(srv.Handler(), target)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("GET %s = %d %q: want a JSON 404 from the wired endpoint", target, rec.Code, rec.Body.String())
		}
	}
}

// The project id is [project] id and nothing else: a registration whose project_id is not the one in its config is refused.
func TestTheServerRefusesARegistrationWhoseIDIsNotTheConfigs(t *testing.T) {
	cfg := serverConfig(t, "")
	cfg.Projects[0].ProjectID = "github-com-example-rom-decomp-0123456789ab"
	if _, err := newServer(cfg); err == nil || !strings.Contains(err.Error(), `names project "test-project"`) {
		t.Fatalf("a registration under another id: %v", err)
	}
}
