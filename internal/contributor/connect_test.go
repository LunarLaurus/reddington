package contributor

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reddington/internal/server"
)

const adminToken = "0123456789abcdef0123456789abcdef"

// realServer is a real coordinator for project "ww" reached over HTTP, with its admin handler driven in-process.
type realServer struct {
	srv  *server.Server
	http *httptest.Server
	hash string
}

func newRealServer(t *testing.T, require bool) *realServer {
	t.Helper()
	pub, _, _ := ed25519.GenerateKey(nil)
	signer, err := server.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	srv, err := server.New(server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 300,
		Projects: []server.ProjectConfig{{
			ProjectID: "ww", ConfigHash: hash, HashVersion: 2, Repo: "https://example.com/ww", BaseCommit: strings.Repeat("b", 40),
			PublicKey: base64.StdEncoding.EncodeToString(pub), RequireContributorKeys: require,
		}},
	}, server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &realServer{srv: srv, http: ts, hash: hash}
}

func (r *realServer) admin(t *testing.T, method, path string, body any) (int, []byte) {
	t.Helper()
	raw, _ := json.Marshal(body)
	req := httptest.NewRequest(method, path, bytes.NewReader(raw))
	req.RemoteAddr = "127.0.0.1:5000"
	req.Header.Set("Authorization", "Bearer "+adminToken)
	rec := httptest.NewRecorder()
	r.srv.AdminHandler(adminToken).ServeHTTP(rec, req)
	return rec.Code, rec.Body.Bytes()
}

func (r *realServer) approve(t *testing.T) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		_, raw := r.admin(t, http.MethodGet, "/admin/connections", nil)
		var list struct {
			Pending []server.PendingView `json:"pending"`
		}
		_ = json.Unmarshal(raw, &list)
		if len(list.Pending) > 0 {
			p := list.Pending[0]
			if code, _ := r.admin(t, http.MethodPost, "/admin/approve", map[string]string{"code": p.Code, "fingerprint": p.Fingerprint}); code != http.StatusOK {
				t.Errorf("approve answered %d", code)
			}
			return
		}
	}
	t.Error("no connection request arrived")
}

func TestConnectingWithAKeyFileStoresTheKeyAndPrintsOnlyCodeFingerprintAndID(t *testing.T) {
	r := newRealServer(t, false)
	path := filepath.Join(t.TempDir(), "contributor.key")
	var out bytes.Buffer
	c := Connector{Store: Store{KeyFile: path, ServerURL: r.http.URL}, Client: r.http.Client(), Out: &out, PollEvery: 5 * time.Millisecond}
	done := make(chan struct{})
	var id string
	var err error
	go func() { defer close(done); id, err = c.Connect(context.Background(), "ww", "build box") }()
	r.approve(t)
	<-done
	if err != nil {
		t.Fatalf("Connect: %v\n%s", err, out.String())
	}
	gotID, key, ok := c.Store.Load("ww")
	if !ok || gotID != id || id != server.ContributorID("ww", key.Public().(ed25519.PublicKey)) {
		t.Fatalf("stored %q %v, want the server-assigned %q", gotID, ok, id)
	}
	fp := server.Fingerprint(key.Public().(ed25519.PublicKey))
	shown := out.String()
	for _, want := range []string{fp, id} {
		if !strings.Contains(shown, want) {
			t.Errorf("the output lacks %q:\n%s", want, shown)
		}
	}
	// Nothing secret reaches the output: not the seed, not the poll token.
	if strings.Contains(shown, base64.StdEncoding.EncodeToString(key.Seed())) || strings.Contains(shown, "poll") {
		t.Fatalf("the output holds a secret:\n%s", shown)
	}
	for _, line := range strings.Split(strings.TrimSpace(shown), "\n") {
		if !strings.Contains(line, "code") && !strings.Contains(line, "operator") && !strings.Contains(line, "fingerprint") &&
			!strings.Contains(line, "Approved") {
			t.Errorf("an unexpected line in the output: %q", line)
		}
	}
}

func TestConnectingAgainAfterARevocationFailsClearly(t *testing.T) {
	r := newRealServer(t, false)
	path := filepath.Join(t.TempDir(), "contributor.key")
	c := Connector{Store: Store{KeyFile: path, ServerURL: r.http.URL}, Client: r.http.Client(), Out: &bytes.Buffer{}, PollEvery: 5 * time.Millisecond}
	done := make(chan struct{})
	var id string
	go func() { defer close(done); id, _ = c.Connect(context.Background(), "ww", "build box") }()
	r.approve(t)
	<-done
	if code, _ := r.admin(t, http.MethodPost, "/admin/revoke", map[string]string{"contributor_id": id}); code != http.StatusOK {
		t.Fatalf("revoke %d", code)
	}
	var out bytes.Buffer
	c.Out = &out
	_, err := c.Connect(context.Background(), "ww", "build box")
	if err == nil || !strings.Contains(err.Error(), "revoked") {
		t.Fatalf("err = %v, want a clear refusal that says the contributor was revoked", err)
	}
	if strings.Contains(out.String(), "code") {
		t.Fatalf("a code was shown for a request the server refused:\n%s", out.String())
	}
}

func TestSignRequestMatchesWhatTheServerVerifies(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	req := server.LeaseRequest{Project: "ww", Hash: strings.Repeat("a", 64), Generator: "flags", Function: "f", ContributorID: "ww-1", ShardCount: 1, SignedAtUnix: 1}
	sig, err := SignRequest(priv, req)
	if err != nil {
		t.Fatal(err)
	}
	req.Signature = sig
	unsigned := req
	unsigned.Signature = nil
	if !verifyCanonical(pub, unsigned, sig) {
		t.Fatal("the signature does not verify over the canonical request")
	}
	unsigned.Generator = "author"
	if verifyCanonical(pub, unsigned, sig) {
		t.Fatal("a changed field still verified")
	}
}

func TestRequiredFromReadsTheProjectDirectory(t *testing.T) {
	dir := `[{"project_id":"ww","config_hash":"h1","require_contributor_keys":true},{"project_id":"ww","config_hash":"h2"},{"project_id":"x","config_hash":"h1"}]`
	for _, c := range []struct {
		project, hash string
		want          bool
	}{{"ww", "h1", true}, {"ww", "h2", false}, {"x", "h1", false}, {"nope", "h1", false}} {
		got, err := RequiredFrom([]byte(dir), c.project, c.hash)
		if err != nil || got != c.want {
			t.Errorf("%s/%s = %v, %v, want %v", c.project, c.hash, got, err, c.want)
		}
	}
	if _, err := RequiredFrom([]byte("not json"), "ww", "h1"); err == nil {
		t.Error("garbage was accepted")
	}
}
