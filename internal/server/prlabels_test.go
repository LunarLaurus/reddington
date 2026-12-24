package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/protocol"
)

// projectWithLabels writes a config that declares the labels (none when labels is empty) and returns its path and hash.
func projectWithLabels(t *testing.T, labels string) (path, hash string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "config", "testdata", "body-harvest.toml"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if labels != "" {
		text += "\n[landing]\npr_labels = " + labels + "\n"
	}
	path = filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if hash, err = config.ConfigHash(cfg); err != nil {
		t.Fatal(err)
	}
	return path, hash
}

func manifestLabels(t *testing.T, srv *Server, project, hash string) []string {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/manifest?project="+project+"&hash="+hash, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /manifest = %d", rec.Code)
	}
	var env protocol.SignedEnvelope
	var m protocol.Manifest
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	return m.PRLabels
}

func serverFor(t *testing.T, path, hash string) (*Server, error) {
	t.Helper()
	signer, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	return New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60, Projects: []ProjectConfig{{
		ProjectID: "bh", ConfigHash: hash, Repo: "https://github.com/example/bh", BaseCommit: strings.Repeat("b", 40),
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ConfigPath: path,
	}}}, WithSigner(signer))
}

func TestTheManifestServesThePRLabelsOfTheRegisteredConfig(t *testing.T) {
	path, hash := projectWithLabels(t, `["minor", "type/feature"]`)
	srv, err := serverFor(t, path, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(manifestLabels(t, srv, "bh", hash), ","); got != "minor,type/feature" {
		t.Fatalf("labels = %q", got)
	}
}

func TestAProjectWithNoLabelsServesNone(t *testing.T) {
	path, hash := projectWithLabels(t, "")
	srv, err := serverFor(t, path, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got := manifestLabels(t, srv, "bh", hash); len(got) != 0 {
		t.Fatalf("labels = %v", got)
	}
}

func TestAConfigThatDoesNotHashToTheRegistrationIsRefused(t *testing.T) {
	path, hash := projectWithLabels(t, `["minor"]`)
	other, _ := projectWithLabels(t, `["major"]`)
	if _, err := serverFor(t, other, hash); err == nil || !strings.Contains(err.Error(), "config_hash") {
		t.Fatalf("error = %v", err)
	}
	if _, err := serverFor(t, path, hash); err != nil {
		t.Fatal(err)
	}
}
