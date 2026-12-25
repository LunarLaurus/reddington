package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/projectcheck"
	"reddington/internal/projectcheck/projecttest"
	"reddington/internal/protocol"
)

// projectWithLabels writes a config that declares the labels (none when labels is empty) and returns its path and hash.
func projectWithLabels(t *testing.T, labels string) (path, hash string) {
	t.Helper()
	extra := ""
	if labels != "" {
		extra = "[landing]\npr_labels = " + labels
	}
	path = projectcheck.ConfigPath(projecttest.Write(t, extra))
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
		ProjectID: "test-project", ConfigHash: hash, HashVersion: 2, Repo: "https://github.com/example/bh", BaseCommit: strings.Repeat("b", 40),
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ConfigPath: path,
	}}}, WithSigner(signer))
}

func TestTheManifestServesThePRLabelsOfTheRegisteredConfig(t *testing.T) {
	path, hash := projectWithLabels(t, `["minor", "type/feature"]`)
	srv, err := serverFor(t, path, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(manifestLabels(t, srv, "test-project", hash), ","); got != "minor,type/feature" {
		t.Fatalf("labels = %q", got)
	}
}

func TestAProjectWithNoLabelsServesNone(t *testing.T) {
	path, hash := projectWithLabels(t, "")
	srv, err := serverFor(t, path, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got := manifestLabels(t, srv, "test-project", hash); len(got) != 0 {
		t.Fatalf("labels = %v", got)
	}
}

func TestAConfigThatDoesNotHashToTheRegistrationIsRefused(t *testing.T) {
	path, hash := projectWithLabels(t, `["minor"]`)
	if _, err := serverFor(t, path, strings.Repeat("e", 64)); err == nil || !strings.Contains(err.Error(), "config_hash") {
		t.Fatalf("error = %v", err)
	}
	if _, err := serverFor(t, path, hash); err != nil {
		t.Fatal(err)
	}
}

// Labels are presentation and not part of the hash: a project whose labels changed after it was registered still
// matches its registration, and the manifest serves the labels the file has now.
func TestChangedLabelsDoNotChangeTheRegistration(t *testing.T) {
	_, hash := projectWithLabels(t, `["minor"]`)
	other, otherHash := projectWithLabels(t, `["major"]`)
	if otherHash != hash {
		t.Fatalf("the labels changed the hash: %s %s", hash, otherHash)
	}
	srv, err := serverFor(t, other, hash)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(manifestLabels(t, srv, "test-project", hash), ","); got != "major" {
		t.Fatalf("labels = %q", got)
	}
}

func TestAConfigThatNamesAnotherProjectIsRefused(t *testing.T) {
	path, hash := projectWithLabels(t, "")
	signer, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	_, err = New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60, Projects: []ProjectConfig{{
		ProjectID: "bh", ConfigHash: hash, HashVersion: 2, Repo: "https://github.com/example/bh", BaseCommit: strings.Repeat("b", 40),
		PublicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=", ConfigPath: path,
	}}}, WithSigner(signer))
	if err == nil || !strings.Contains(err.Error(), `names project "test-project"`) {
		t.Fatalf("error = %v", err)
	}
}
