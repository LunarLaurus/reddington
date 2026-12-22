package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func newSecondProject(t *testing.T, f *fixture) {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("c", 64)
	if err := f.srv.Register("project-b", hash, "https://example.com/b", strings.Repeat("2", 40), pub); err != nil {
		t.Fatal(err)
	}
}

func TestProjectsEndpointListsRegisteredGenerations(t *testing.T) {
	f := newFixture(t)
	newSecondProject(t, f)

	rec := f.get(t, "/projects")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
	}
	var got []PublicProject
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 {
		t.Fatalf("projects = %d, want 2: %s", len(got), rec.Body.String())
	}
	if got[0].ProjectID != "project-a" || got[1].ProjectID != "project-b" {
		t.Fatalf("projects not in stable order: %+v", got)
	}
	if got[0].ConfigHash != f.configHash || got[0].Repo != f.repo {
		t.Fatalf("first project incorrect: %+v", got[0])
	}
}

func TestProjectsEndpointExposesNoPrivateData(t *testing.T) {
	f := newFixture(t)
	rec := f.get(t, "/projects")
	for _, bad := range []string{"ghp_", "token", "private", "baserom", "secret"} {
		if strings.Contains(strings.ToLower(rec.Body.String()), bad) {
			t.Fatalf("public directory leaked %q: %s", bad, rec.Body.String())
		}
	}
}

func TestProjectsEndpointRejectsWrongMethod(t *testing.T) {
	f := newFixture(t)
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/projects", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("status = %d", rec.Code)
	}
}
