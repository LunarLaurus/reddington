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
	"reddington/internal/server"
)

const romConfig = `[project]
id = "rom-project"
repo = "https://github.com/example/rom-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[rom]
name = "game.rom"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]

[server]
url = "https://coordinator.example.org"

[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"

[assets]
manifest = "assets.json"

[build]
command = "make"
verify_command = "make verify"
match_gate = "rom-sha1"

[work]
generators = ["permute"]
shard_count = 4
salt = "0123456789abcdef"
`

// serverConfig writes the project's config file and returns a server config that registers it (and a second project that
// names no config file).
func serverConfig(t *testing.T, hashOverride string) server.Config {
	t.Helper()
	cfgPath := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte(romConfig), 0o600); err != nil {
		t.Fatal(err)
	}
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
			{ProjectID: "rom-project", ConfigHash: hash, Repo: cfg.Project.Repo, BaseCommit: cfg.Project.BaseCommit, PublicKey: key, ConfigPath: cfgPath},
			{ProjectID: "no-kit", ConfigHash: strings.Repeat("c", 64), Repo: "https://github.com/example/x", BaseCommit: strings.Repeat("d", 40), PublicKey: key},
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
	page := fetch(h, "/agents.md?project=rom-project")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), "# Contribute to rom-project") {
		t.Fatalf("GET /agents.md = %d %q", page.Code, page.Body.String())
	}
	if v := fetch(h, "/kit/version?project=rom-project"); v.Code != http.StatusOK || !strings.Contains(v.Body.String(), `"version"`) {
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

func TestTheFunctionViewsAreWiredButAProjectWithoutAListHasNone(t *testing.T) {
	srv, err := newServer(serverConfig(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	// The endpoints exist (an unknown project is a JSON error, not the router's plain 404 page) ...
	for _, target := range []string{"/bands?project=rom-project", "/packet?project=rom-project&function=fn_a"} {
		rec := fetch(srv.Handler(), target)
		if rec.Code != http.StatusNotFound || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("GET %s = %d %q: want a JSON 404 from the wired endpoint", target, rec.Code, rec.Body.String())
		}
	}
}

func TestTheKitIsServedUnderTheRegisteredProjectID(t *testing.T) {
	cfg := serverConfig(t, "")
	cfg.Projects[0].ProjectID = "github-com-example-rom-decomp-0123456789ab" // the id the server registers differs from the config's
	srv, err := newServer(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rec := fetch(srv.Handler(), "/agents.md?project="+cfg.Projects[0].ProjectID); rec.Code != http.StatusOK {
		t.Fatalf("GET under the registered id = %d", rec.Code)
	}
	if rec := fetch(srv.Handler(), "/agents.md?project=rom-project"); rec.Code != http.StatusNotFound {
		t.Fatalf("GET under the id written in the config = %d, want 404", rec.Code)
	}
}
