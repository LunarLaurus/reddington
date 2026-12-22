package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"reddington/internal/protocol"
)

func errorCode(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	var body struct {
		Error string `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode error body %q: %v", rec.Body.String(), err)
	}
	return body.Error
}

func TestTamperedResultSignatureRejected(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	req := f.result(t, sl, rows(1))
	req.Signature[0] ^= 0xff
	rec := f.post(t, "/result", req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered result signature = %d, want 401; body %s", rec.Code, rec.Body.String())
	}
	if errorCode(t, rec) != "bad_signature" {
		t.Fatalf("error = %q, want bad_signature", errorCode(t, rec))
	}
	assertNoRows(t, f)
}

func TestTamperedLeaseSignatureRejected(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	req := f.result(t, sl, rows(1))
	req.LeaseSignature[len(req.LeaseSignature)-1] ^= 0xff
	rec := f.post(t, "/result", req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered lease signature = %d, want 401; body %s", rec.Code, rec.Body.String())
	}
	assertNoRows(t, f)
}

func TestTamperedLeaseContentsRejected(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	req := f.result(t, sl, rows(1))
	req.Lease.ShardIndex++ // signature no longer matches the lease bytes
	rec := f.post(t, "/result", req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered lease contents = %d, want 401; body %s", rec.Code, rec.Body.String())
	}
	assertNoRows(t, f)
}

func TestMismatchedLeaseRejected(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	req := f.result(t, sl, rows(1))
	req.Result.JobKey = "not-the-lease-job-key"
	req.Result.ProjectID = f.projectID
	payload, err := canonicalJSON(req.Result)
	if err != nil {
		t.Fatal(err)
	}
	req.Signature = ed25519.Sign(f.contributorPriv, payload)
	rec := f.post(t, "/result", req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("mismatched job key = %d, want 400; body %s", rec.Code, rec.Body.String())
	}
	assertNoRows(t, f)
}

func TestExpiredLeaseRejected(t *testing.T) {
	signer, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	srv, err := New(Config{
		ListenAddress:   DefaultListenAddr,
		StateDir:        t.TempDir(),
		LeaseTTLSeconds: 60,
	}, WithSigner(signer), WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{srv: srv, signer: signer, contributorPub: pub, contributorPriv: priv,
		projectID: "project-a", configHash: strings.Repeat("a", 64),
		repo: "https://github.com/example/project-a", baseCommit: strings.Repeat("b", 40)}
	if err := srv.Register(f.projectID, f.configHash, f.repo, f.baseCommit, pub); err != nil {
		t.Fatal(err)
	}
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	clock.add(2 * time.Minute)
	req := f.result(t, sl, rows(1))
	rec := f.post(t, "/result", req)
	if rec.Code != http.StatusGone {
		t.Fatalf("expired lease = %d, want 410; body %s", rec.Code, rec.Body.String())
	}
	assertNoRows(t, f)
}

func TestRenewExpiredLeaseRejected(t *testing.T) {
	signer, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	clock := &testClock{now: time.Unix(1_700_000_000, 0)}
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60},
		WithSigner(signer), WithClock(clock.Now))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Register("p", strings.Repeat("a", 64), "https://example.com/p", strings.Repeat("b", 40), pub); err != nil {
		t.Fatal(err)
	}
	f := &fixture{srv: srv, signer: signer, projectID: "p", configHash: strings.Repeat("a", 64)}
	sl := f.claim(t, "p", f.configHash, "permute", "alice", 4)
	clock.add(2 * time.Minute)
	rec := f.post(t, "/renew", RenewRequest(sl))
	if rec.Code != http.StatusGone {
		t.Fatalf("renew expired = %d, want 410; body %s", rec.Code, rec.Body.String())
	}
}

func TestUnregisteredProjectFailClosed(t *testing.T) {
	f := newFixture(t)
	if rec := f.get(t, "/manifest?project=unknown&hash="+f.configHash); rec.Code != http.StatusNotFound {
		t.Fatalf("manifest unknown = %d", rec.Code)
	}
	rec := f.post(t, "/lease", LeaseRequest{Project: "unknown", Hash: f.configHash, Generator: "permute", ShardCount: 4})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("lease unknown = %d, want 404; body %s", rec.Code, rec.Body.String())
	}
	// A signed result for an unregistered project id is refused.
	payload := strings.Repeat("a", 64)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	res := protocol.Result{LeaseID: "x", ProjectID: "unknown", ConfigHash: payload, JobKey: "x", ContributorID: "alice",
		Rows: []protocol.ResultRow{{Key: "k"}}}
	canonical, err := canonicalJSON(res)
	if err != nil {
		t.Fatal(err)
	}
	rec = f.post(t, "/result", ResultRequest{Result: res, Signature: ed25519.Sign(priv, canonical)})
	if rec.Code != http.StatusNotFound {
		t.Fatalf("result unknown = %d, want 404; body %s", rec.Code, rec.Body.String())
	}
}

func TestTwoProjectIsolation(t *testing.T) {
	signer, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60}, WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	pubA, privA, _ := ed25519.GenerateKey(rand.Reader)
	pubB, privB, _ := ed25519.GenerateKey(rand.Reader)
	hashA, hashB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	if err := srv.Register("project-a", hashA, "https://example.com/a", strings.Repeat("1", 40), pubA); err != nil {
		t.Fatal(err)
	}
	if err := srv.Register("project-b", hashB, "https://example.com/b", strings.Repeat("2", 40), pubB); err != nil {
		t.Fatal(err)
	}
	f := &fixture{srv: srv, signer: signer}

	slA := f.claim(t, "project-a", hashA, "permute", "alice", 4)
	slB := f.claim(t, "project-b", hashB, "permute", "bob", 4)
	if slA.Lease.JobKey == slB.Lease.JobKey {
		t.Fatal("job keys collided across projects")
	}

	signAndSubmit := func(sl SignedLease, priv ed25519.PrivateKey, key string) {
		res := protocol.Result{LeaseID: sl.Lease.ID, ProjectID: sl.Lease.ProjectID, ConfigHash: sl.Lease.ConfigHash,
			JobKey: sl.Lease.JobKey, ContributorID: "c", Rows: []protocol.ResultRow{{Key: key}}}
		payload, err := canonicalJSON(res)
		if err != nil {
			t.Fatal(err)
		}
		rec := f.post(t, "/result", ResultRequest{Lease: sl.Lease, LeaseSignature: sl.Signature, Result: res,
			Signature: ed25519.Sign(priv, payload)})
		if rec.Code != http.StatusOK {
			t.Fatalf("submit %s = %d, body %s", key, rec.Code, rec.Body.String())
		}
	}
	signAndSubmit(slA, privA, "key-A")
	signAndSubmit(slB, privB, "key-B")

	ledgerA := f.get(t, "/ledger?project=project-a").Body.String()
	ledgerB := f.get(t, "/ledger?project=project-b").Body.String()
	if strings.Contains(ledgerA, "key-B") || strings.Contains(ledgerA, slB.Lease.JobKey) {
		t.Fatalf("project A sees project B data: %s", ledgerA)
	}
	if strings.Contains(ledgerB, "key-A") || strings.Contains(ledgerB, slA.Lease.JobKey) {
		t.Fatalf("project B sees project A data: %s", ledgerB)
	}

	metricsA := f.get(t, "/metrics?project=project-a").Body.String()
	metricsB := f.get(t, "/metrics?project=project-b").Body.String()
	if strings.Contains(metricsA, "project-b") || strings.Contains(metricsB, "project-a") {
		t.Fatalf("metrics cross-contaminated: A=%s B=%s", metricsA, metricsB)
	}

	// Project A's key cannot author a result for project B's lease.
	res := protocol.Result{LeaseID: slB.Lease.ID, ProjectID: slB.Lease.ProjectID, ConfigHash: slB.Lease.ConfigHash,
		JobKey: slB.Lease.JobKey, ContributorID: "c", Rows: []protocol.ResultRow{{Key: "cross"}}}
	payload, _ := canonicalJSON(res)
	rec := f.post(t, "/result", ResultRequest{Lease: slB.Lease, LeaseSignature: slB.Signature, Result: res,
		Signature: ed25519.Sign(privA, payload)})
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("cross-project key = %d, want 401; body %s", rec.Code, rec.Body.String())
	}
}

func assertNoRows(t *testing.T, f *fixture) {
	t.Helper()
	rec := f.get(t, "/metrics")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d", rec.Code)
	}
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	var m Metrics
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	if m.TotalRows != 0 {
		t.Fatalf("rows were merged despite rejection: %+v", m)
	}
}

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}
