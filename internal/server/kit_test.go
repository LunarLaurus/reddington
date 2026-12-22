package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type fakeKit map[string][2]string // project -> {page, version}

func (f fakeKit) Page(project string) (string, string, bool) {
	v, ok := f[project]
	return v[0], v[1], ok
}

func kitServer(t *testing.T, source KitSource) http.Handler {
	t.Helper()
	opts := []Option{WithSigner(mustSigner(t))}
	if source != nil {
		opts = append(opts, WithKit(source))
	}
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir()}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	return srv.Handler()
}

func get(h http.Handler, target string, header ...string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, target, nil)
	for i := 0; i+1 < len(header); i += 2 {
		req.Header.Set(header[i], header[i+1])
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestAgentsMDIsServedWithItsVersionAsETag(t *testing.T) {
	h := kitServer(t, fakeKit{"p": {"# Contribute\n", "v1"}})
	rec := get(h, "/agents.md?project=p")
	if rec.Code != http.StatusOK || rec.Body.String() != "# Contribute\n" {
		t.Fatalf("GET /agents.md = %d %q", rec.Code, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/markdown") {
		t.Fatalf("content type = %q", ct)
	}
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("X-Content-Type-Options = %q, want nosniff", rec.Header().Get("X-Content-Type-Options"))
	}
	if rec.Header().Get("ETag") != `"v1"` {
		t.Fatalf("ETag = %q", rec.Header().Get("ETag"))
	}
}

func TestAgentsMDAnswers304WhenTheVersionIsUnchanged(t *testing.T) {
	h := kitServer(t, fakeKit{"p": {"page", "v1"}})
	if rec := get(h, "/agents.md?project=p", "If-None-Match", `"v1"`); rec.Code != http.StatusNotModified {
		t.Fatalf("matching ETag gave %d", rec.Code)
	}
	if rec := get(h, "/agents.md?project=p", "If-None-Match", `"old"`); rec.Code != http.StatusOK {
		t.Fatalf("stale ETag gave %d", rec.Code)
	}
}

func TestKitVersionIsCheapJSON(t *testing.T) {
	h := kitServer(t, fakeKit{"p": {"page", "v1"}})
	rec := get(h, "/kit/version?project=p")
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"version":"v1"`) {
		t.Fatalf("GET /kit/version = %d %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "page") {
		t.Fatal("the version endpoint returned the page")
	}
}

func TestKitUnknownOrMissingProjectIsRefused(t *testing.T) {
	h := kitServer(t, fakeKit{"p": {"page", "v1"}})
	if rec := get(h, "/agents.md?project=nope"); rec.Code != http.StatusNotFound {
		t.Fatalf("unknown project gave %d", rec.Code)
	}
	if rec := get(h, "/agents.md"); rec.Code != http.StatusBadRequest {
		t.Fatalf("missing project gave %d", rec.Code)
	}
	if rec := get(h, "/kit/version?project=../x"); rec.Code != http.StatusNotFound && rec.Code != http.StatusBadRequest {
		t.Fatalf("hostile project gave %d", rec.Code)
	}
}

func TestWithoutAKitSourceTheEndpointsDoNotExist(t *testing.T) {
	h := kitServer(t, nil)
	for _, path := range []string{"/agents.md?project=p", "/kit/version?project=p"} {
		if rec := get(h, path); rec.Code != http.StatusNotFound {
			t.Fatalf("%s gave %d without a kit source", path, rec.Code)
		}
	}
}
