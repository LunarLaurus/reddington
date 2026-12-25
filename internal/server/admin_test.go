package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/platform"
)

const testAdminToken = "0123456789abcdef0123456789abcdef"

func (f *connectFixture) admin(t *testing.T, method, path string, body any, mutate ...func(*http.Request)) *httptest.ResponseRecorder {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, strings.NewReader(string(raw)))
	req.RemoteAddr = "127.0.0.1:4000"
	req.Header.Set("Authorization", "Bearer "+testAdminToken)
	for _, m := range mutate {
		m(req)
	}
	rec := httptest.NewRecorder()
	f.srv.AdminHandler(testAdminToken).ServeHTTP(rec, req)
	return rec
}

func TestThePublicPortHasNoAdminRoutes(t *testing.T) {
	f := newConnectFixture(t)
	for _, c := range []struct{ method, path string }{
		{"GET", "/admin/connections"}, {"POST", "/admin/approve"}, {"POST", "/admin/deny"}, {"POST", "/admin/revoke"},
		{"GET", "/admin/contributors"}, {"GET", "/admin"},
	} {
		req := httptest.NewRequest(c.method, c.path, strings.NewReader(`{}`))
		req.Header.Set("Authorization", "Bearer "+testAdminToken)
		req.RemoteAddr = "127.0.0.1:1"
		rec := httptest.NewRecorder()
		f.h.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s on the public handler = %d, want 404", c.method, c.path, rec.Code)
		}
	}
}

func TestTheAdminHandlerWantsTheTokenAndALoopbackPeer(t *testing.T) {
	f := newConnectFixture(t)
	noToken := func(r *http.Request) { r.Header.Del("Authorization") }
	wrong := func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+strings.Repeat("0", 32)) }
	remote := func(r *http.Request) { r.RemoteAddr = "203.0.113.5:9" }
	tunnel := func(r *http.Request) { r.Header.Set("CF-Connecting-IP", "203.0.113.5") }
	forwarded := func(r *http.Request) { r.Header.Set("X-Forwarded-For", "203.0.113.5") }
	for name, m := range map[string]func(*http.Request){"no token": noToken, "wrong token": wrong, "remote peer": remote, "tunnel header": tunnel, "forwarded": forwarded} {
		if rec := f.admin(t, "GET", "/admin/connections", nil, m); rec.Code != http.StatusForbidden {
			t.Errorf("%s: %d, want 403", name, rec.Code)
		}
	}
	if rec := f.admin(t, "GET", "/admin/connections", nil); rec.Code != http.StatusOK {
		t.Fatalf("good request: %d %s", rec.Code, rec.Body.String())
	}
	if rec := f.srv.AdminHandler(""); rec == nil {
		t.Fatal("nil handler")
	}
	empty := httptest.NewRecorder()
	req := httptest.NewRequest("GET", "/admin/connections", nil)
	req.RemoteAddr = "127.0.0.1:1"
	f.srv.AdminHandler("").ServeHTTP(empty, req)
	if empty.Code != http.StatusForbidden {
		t.Fatalf("an empty configured token let a tokenless request in: %d", empty.Code)
	}
}

func TestAdminApproveNeedsTheFingerprintTheOperatorSaw(t *testing.T) {
	f := newConnectFixture(t)
	reply, pub := f.connect(t, "ada's laptop")
	rec := f.admin(t, "GET", "/admin/connections", nil)
	var list struct {
		Pending []PendingView `json:"pending"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Pending) != 1 || list.Pending[0].Fingerprint != fingerprint(pub) {
		t.Fatalf("list = %s", rec.Body.String())
	}
	if rec := f.admin(t, "POST", "/admin/approve", map[string]string{"code": reply.Code}); rec.Code != http.StatusBadRequest {
		t.Fatalf("approve without a fingerprint: %d", rec.Code)
	}
	if rec := f.admin(t, "POST", "/admin/approve", map[string]string{"code": reply.Code, "fingerprint": strings.Repeat("00:", 15) + "00"}); rec.Code != http.StatusConflict {
		t.Fatalf("approve with another fingerprint: %d", rec.Code)
	}
	if code, _ := f.poll(t, reply.PollToken); code != http.StatusAccepted {
		t.Fatalf("a refused approval changed the state: %d", code)
	}
	rec = f.admin(t, "POST", "/admin/approve", map[string]string{"code": reply.Code, "fingerprint": fingerprint(pub)})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), contributorID("p", pub)) {
		t.Fatalf("approve: %d %s", rec.Code, rec.Body.String())
	}
	if code, body := f.poll(t, reply.PollToken); code != http.StatusOK || body["contributor_id"] != contributorID("p", pub) {
		t.Fatalf("poll after approve: %d %v", code, body)
	}
}

func TestAdminDenyListAndRevoke(t *testing.T) {
	f := newConnectFixture(t)
	denied, _ := f.connect(t, "no")
	if rec := f.admin(t, "POST", "/admin/deny", map[string]string{"code": denied.Code}); rec.Code != http.StatusOK {
		t.Fatalf("deny: %d", rec.Code)
	}
	if code, _ := f.poll(t, denied.PollToken); code != http.StatusForbidden {
		t.Fatalf("poll after deny: %d", code)
	}
	if rec := f.admin(t, "POST", "/admin/deny", map[string]string{"code": "NOSUCHCD"}); rec.Code != http.StatusNotFound {
		t.Fatalf("deny unknown: %d", rec.Code)
	}
	reply, pub := f.connect(t, "yes")
	f.admin(t, "POST", "/admin/approve", map[string]string{"code": reply.Code, "fingerprint": fingerprint(pub)})
	var list struct {
		Contributors []Contributor `json:"contributors"`
	}
	rec := f.admin(t, "GET", "/admin/contributors", nil)
	_ = json.Unmarshal(rec.Body.Bytes(), &list)
	if len(list.Contributors) != 1 || list.Contributors[0].Revoked {
		t.Fatalf("contributors = %s", rec.Body.String())
	}
	id := list.Contributors[0].ID
	if rec := f.admin(t, "POST", "/admin/revoke", map[string]string{"contributor_id": id}); rec.Code != http.StatusOK {
		t.Fatalf("revoke: %d", rec.Code)
	}
	if rec := f.admin(t, "POST", "/admin/revoke", map[string]string{"contributor_id": "ghost-00000000"}); rec.Code != http.StatusNotFound {
		t.Fatalf("revoke unknown: %d", rec.Code)
	}
	if c, _ := f.srv.contributor(id); !c.Revoked {
		t.Fatal("not revoked")
	}
}

func TestTheAdminDescriptorIsPrivateAndRoundTrips(t *testing.T) {
	dir := t.TempDir()
	token, err := NewAdminToken()
	if err != nil || len(token) != 32 {
		t.Fatalf("token %q, %v", token, err)
	}
	if err := WriteAdminDescriptor(dir, "127.0.0.1:41234", token); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		info, _ := os.Stat(filepath.Join(dir, "admin.json"))
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", info.Mode().Perm())
		}
	}
	// Owner-only on every OS: on Windows a protected DACL for the current user alone.
	if err := platform.CheckOwnerOnly(filepath.Join(dir, "admin.json")); err != nil {
		t.Fatalf("admin.json is not owner-only: %v", err)
	}
	addr, got, err := ReadAdminDescriptor(dir)
	if err != nil || addr != "127.0.0.1:41234" || got != token {
		t.Fatalf("read: %q %q %v", addr, got, err)
	}
	if err := WriteAdminDescriptor(dir, "0.0.0.0:1", token); err == nil {
		t.Fatal("a non-loopback admin address was accepted")
	}
	if err := WriteAdminDescriptor(dir, "example.com:1", token); err == nil {
		t.Fatal("a named host was accepted")
	}
	if _, _, err := ReadAdminDescriptor(t.TempDir()); err == nil {
		t.Fatal("a missing descriptor read cleanly")
	}
}

func TestAnEmptyBearerTokenIsNotAnEmptyConfiguredToken(t *testing.T) {
	f := newConnectFixture(t)
	req := httptest.NewRequest("GET", "/admin/connections", nil)
	req.RemoteAddr = "127.0.0.1:1"
	req.Header.Set("Authorization", "Bearer ")
	rec := httptest.NewRecorder()
	f.srv.AdminHandler("").ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("an empty token matched an empty configured token: %d", rec.Code)
	}
}
