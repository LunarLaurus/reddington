package mcp

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"reddington/internal/platform"
	"reddington/internal/server"
	"reddington/internal/worker"
)

const adminToken = "0123456789abcdef0123456789abcdef"

// realServer is a real coordinator for project "ww", reached over HTTP, with its admin handler driven in-process.
type realServer struct {
	srv         *server.Server
	http        *httptest.Server
	projectPriv ed25519.PrivateKey
	hash        string
	// serverKey is the key the coordinator signs its manifests with.
	serverKey ed25519.PublicKey
}

func newRealServer(t *testing.T, require bool, wrap func(http.Handler) http.Handler) *realServer {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(nil)
	hash := strings.Repeat("a", 64)
	signer, err := server.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	cfg := server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 300,
		Projects: []server.ProjectConfig{{
			ProjectID: "ww", ConfigHash: hash, HashVersion: 2, Repo: "https://example.com/ww", BaseCommit: strings.Repeat("b", 40),
			PublicKey: b64(pub), RequireContributorKeys: require,
		}},
	}
	srv, err := server.New(cfg, server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	if wrap != nil {
		h = wrap(h)
	}
	ts := httptest.NewServer(h)
	t.Cleanup(ts.Close)
	return &realServer{srv: srv, http: ts, projectPriv: priv, hash: hash, serverKey: signer.PublicKey()}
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

// decide waits for a pending request and approves or denies it the way the operator's command does.
func (r *realServer) decide(t *testing.T, approve bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, raw := r.admin(t, http.MethodGet, "/admin/connections", nil)
		var list struct {
			Pending []server.PendingView `json:"pending"`
		}
		_ = json.Unmarshal(raw, &list)
		if len(list.Pending) > 0 {
			p := list.Pending[0]
			if approve {
				if code, _ := r.admin(t, http.MethodPost, "/admin/approve", map[string]string{"code": p.Code, "fingerprint": p.Fingerprint}); code != http.StatusOK {
					t.Errorf("approve answered %d", code)
				}
			} else if code, _ := r.admin(t, http.MethodPost, "/admin/deny", map[string]string{"code": p.Code}); code != http.StatusOK {
				t.Errorf("deny answered %d", code)
			}
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Error("no connection request arrived")
}

func newConnector(r *realServer, ring platform.Keyring, out *bytes.Buffer) Connector {
	return Connector{
		Store: ContributorStore{Keyring: ring, ServerURL: r.http.URL}, Client: r.http.Client(), Out: out, PollEvery: 5 * time.Millisecond,
	}
}

func connectInBackground(c Connector, project string) (func() (string, error), *sync.WaitGroup) {
	var wg sync.WaitGroup
	var id string
	var err error
	wg.Add(1)
	go func() {
		defer wg.Done()
		id, err = c.Connect(context.Background(), project, "ada's laptop")
	}()
	return func() (string, error) { wg.Wait(); return id, err }, &wg
}

func TestConnectGetsTheServerAssignedIDAndKeepsTheKeyInTheKeyring(t *testing.T) {
	r := newRealServer(t, false, nil)
	ring := platform.NewFakeKeyring()
	var out bytes.Buffer
	wait, _ := connectInBackground(newConnector(r, ring, &out), "ww")
	r.decide(t, true)
	id, err := wait()
	if err != nil {
		t.Fatalf("Connect: %v\n%s", err, out.String())
	}
	store := ContributorStore{Keyring: ring, ServerURL: r.http.URL}
	gotID, key, ok := store.Load("ww")
	if !ok || gotID != id || key == nil {
		t.Fatalf("store: %q %v %v", gotID, key != nil, ok)
	}
	if want := server.ContributorID("ww", key.Public().(ed25519.PublicKey)); id != want {
		t.Fatalf("id = %q, want %q", id, want)
	}
	if c, ok := r.srv.Contributor(id); !ok || c.Project != "ww" || c.Label != "ada's laptop" {
		t.Fatalf("the server does not hold the contributor: %+v %v", c, ok)
	}
	shown := out.String()
	fp := server.Fingerprint(key.Public().(ed25519.PublicKey))
	if !strings.Contains(shown, fp) || !strings.Contains(shown, "reddington-server approve") {
		t.Fatalf("the user is not told what to compare and run:\n%s", shown)
	}
	seed := b64(key.Seed())
	if strings.Contains(shown, seed) {
		t.Fatal("the private key was printed")
	}
}

func TestConnectingAgainReusesTheKey(t *testing.T) {
	r := newRealServer(t, false, nil)
	ring := platform.NewFakeKeyring()
	var ids []string
	for i := 0; i < 2; i++ {
		var out bytes.Buffer
		wait, _ := connectInBackground(newConnector(r, ring, &out), "ww")
		r.decide(t, true)
		id, err := wait()
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	if ids[0] != ids[1] {
		t.Fatalf("ids differ: %v", ids)
	}
}

func TestADeniedConnectionStoresNoIdentity(t *testing.T) {
	r := newRealServer(t, false, nil)
	ring := platform.NewFakeKeyring()
	var out bytes.Buffer
	wait, _ := connectInBackground(newConnector(r, ring, &out), "ww")
	r.decide(t, false)
	if _, err := wait(); err == nil || !strings.Contains(err.Error(), "denied") {
		t.Fatalf("err = %v", err)
	}
	if _, _, ok := (ContributorStore{Keyring: ring, ServerURL: r.http.URL}).Load("ww"); ok {
		t.Fatal("an identity was stored after a denial")
	}
}

func TestConnectStopsWhenTheContextEnds(t *testing.T) {
	r := newRealServer(t, false, nil)
	var out bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	if _, err := newConnector(r, platform.NewFakeKeyring(), &out).Connect(ctx, "ww", "x"); err == nil {
		t.Fatal("Connect returned without an answer")
	}
}

func TestConnectRefusesAServerThatNamesAnotherKey(t *testing.T) {
	r := newRealServer(t, false, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path == "/connect/poll" {
				_, _ = w.Write([]byte(`{"status":"approved","contributor_id":"ww-deadbeef","project":"ww","fingerprint":"00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff"}`))
				return
			}
			next.ServeHTTP(w, req)
		})
	})
	ring := platform.NewFakeKeyring()
	var out bytes.Buffer
	_, err := newConnector(r, ring, &out).Connect(context.Background(), "ww", "x")
	if err == nil || !strings.Contains(err.Error(), "fingerprint") {
		t.Fatalf("err = %v", err)
	}
	if _, _, ok := (ContributorStore{Keyring: ring, ServerURL: r.http.URL}).Load("ww"); ok {
		t.Fatal("an identity the server made up was stored")
	}
}

func TestConnectReportsAnUnknownProjectAndABadLabel(t *testing.T) {
	r := newRealServer(t, false, nil)
	var out bytes.Buffer
	c := newConnector(r, platform.NewFakeKeyring(), &out)
	if _, err := c.Connect(context.Background(), "nope", "x"); err == nil {
		t.Fatal("an unknown project connected")
	}
	if _, err := c.Connect(context.Background(), "ww", ""); err == nil {
		t.Fatal("an empty label connected")
	}
}

func TestIdentitiesAreKeptApartPerServerAndProject(t *testing.T) {
	ring := platform.NewFakeKeyring()
	a := ContributorStore{Keyring: ring, ServerURL: "https://a.example"}
	b := ContributorStore{Keyring: ring, ServerURL: "https://b.example"}
	k1, err := a.loadOrCreate("ww")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.saveID("ww", "ww-00000000"); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := b.Load("ww"); ok {
		t.Fatal("another server's identity leaked")
	}
	if _, _, ok := a.Load("other"); ok {
		t.Fatal("another project's identity leaked")
	}
	if id, key, ok := a.Load("ww"); !ok || id != "ww-00000000" || !bytes.Equal(key, k1) {
		t.Fatalf("Load = %q %v", id, ok)
	}
	// A trailing slash is the same server.
	if id, _, ok := (ContributorStore{Keyring: ring, ServerURL: "https://a.example/"}).Load("ww"); !ok || id == "" {
		t.Fatal("a trailing slash is a different server")
	}
	// The env-supplied project key source is not touched by any of this.
	if _, err := worker.DefaultKeySource(func(string) string { return "" }, ring).Load("ww"); err == nil {
		t.Fatal("the contributor key doubled as a project submission key")
	}
}
