package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

// fixture is the shared test harness. All keys are generated in memory and all
// state lives under t.TempDir(), so no test touches real credentials or paths.
type fixture struct {
	srv             *Server
	signer          Signer
	contributorPub  ed25519.PublicKey
	contributorPriv ed25519.PrivateKey
	projectID       string
	configHash      string
	repo            string
	baseCommit      string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	signer, err := GenerateSigner()
	if err != nil {
		t.Fatalf("GenerateSigner: %v", err)
	}
	cfg := Config{
		ListenAddress:   DefaultListenAddr,
		StateDir:        t.TempDir(),
		LeaseTTLSeconds: 60,
	}
	srv, err := New(cfg, WithSigner(signer))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	f := &fixture{
		srv:             srv,
		signer:          signer,
		contributorPub:  pub,
		contributorPriv: priv,
		projectID:       "project-a",
		configHash:      strings.Repeat("a", 64),
		repo:            "https://github.com/example/project-a",
		baseCommit:      strings.Repeat("b", 40),
	}
	if err := srv.Register(f.projectID, f.configHash, f.repo, f.baseCommit, pub); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return f
}

func (f *fixture) post(t *testing.T, path string, v any) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshal request: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (f *fixture) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	f.srv.Handler().ServeHTTP(rec, req)
	return rec
}

func (f *fixture) claim(t *testing.T, project, hash, generator, contributor string, shardCount int) SignedLease {
	t.Helper()
	rec := f.post(t, "/lease", LeaseRequest{
		Project:       project,
		Hash:          hash,
		Generator:     generator,
		ContributorID: contributor,
		ShardCount:    shardCount,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /lease = %d, body %s", rec.Code, rec.Body.String())
	}
	var sl SignedLease
	if err := json.Unmarshal(rec.Body.Bytes(), &sl); err != nil {
		t.Fatalf("decode lease response: %v; body %s", err, rec.Body.String())
	}
	return sl
}

func (f *fixture) result(t *testing.T, sl SignedLease, rows []protocol.ResultRow) ResultRequest {
	t.Helper()
	res := protocol.Result{
		LeaseID:       sl.Lease.ID,
		ProjectID:     sl.Lease.ProjectID,
		ConfigHash:    sl.Lease.ConfigHash,
		JobKey:        sl.Lease.JobKey,
		ContributorID: "alice",
		Rows:          rows,
	}
	payload, err := canonicalJSON(res)
	if err != nil {
		t.Fatalf("canonicalJSON: %v", err)
	}
	return ResultRequest{
		Lease:          sl.Lease,
		LeaseSignature: sl.Signature,
		Result:         res,
		Signature:      ed25519.Sign(f.contributorPriv, payload),
	}
}

func decodeEnvelope(t *testing.T, rec *httptest.ResponseRecorder) protocol.SignedEnvelope {
	t.Helper()
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v; body %s", err, rec.Body.String())
	}
	return env
}

func rows(n int) []protocol.ResultRow {
	out := make([]protocol.ResultRow, n)
	for i := range out {
		out[i] = protocol.ResultRow{
			Name:    "candidate",
			Key:     "key-" + string(rune('A'+i)),
			Outcome: "improved",
			Score:   i + 1,
		}
	}
	return out
}

func TestHealth(t *testing.T) {
	f := newFixture(t)
	rec := f.get(t, "/health")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /health = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var body map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode health: %v", err)
	}
	if body["status"] != "ok" {
		t.Fatalf("health status = %v, want ok", body["status"])
	}
}

func TestManifestSignedAndVerified(t *testing.T) {
	f := newFixture(t)
	path := "/manifest?project=" + f.projectID + "&hash=" + f.configHash
	rec := f.get(t, path)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /manifest = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	env := decodeEnvelope(t, rec)
	if !f.signer.Verify(env.Payload, env.Signature) {
		t.Fatal("manifest signature did not verify with server public key")
	}
	var manifest protocol.Manifest
	if err := json.Unmarshal(env.Payload, &manifest); err != nil {
		t.Fatalf("decode manifest payload: %v", err)
	}
	if manifest.ProjectID != f.projectID || manifest.ConfigHash != f.configHash {
		t.Fatalf("manifest identity = %+v", manifest)
	}
	if manifest.Repo != f.repo || manifest.BaseCommit != f.baseCommit {
		t.Fatalf("manifest repo/commit = %+v", manifest)
	}
	wantKey := base64.StdEncoding.EncodeToString(f.signer.PublicKey())
	if manifest.ServerPublicKey != wantKey {
		t.Fatalf("manifest server key = %q, want %q", manifest.ServerPublicKey, wantKey)
	}
	if manifest.ShardCount <= 0 {
		t.Fatalf("manifest shard count = %d, want > 0", manifest.ShardCount)
	}
}

func TestManifestFailClosed(t *testing.T) {
	f := newFixture(t)
	cases := []struct {
		name string
		path string
		want int
	}{
		{"missing project", "/manifest?hash=" + f.configHash, http.StatusBadRequest},
		{"missing hash", "/manifest?project=" + f.projectID, http.StatusBadRequest},
		{"unregistered project", "/manifest?project=unknown&hash=" + f.configHash, http.StatusNotFound},
		{"wrong hash", "/manifest?project=" + f.projectID + "&hash=" + strings.Repeat("0", 64), http.StatusNotFound},
		{"bad hash shape", "/manifest?project=" + f.projectID + "&hash=xyz", http.StatusBadRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := f.get(t, tc.path)
			if rec.Code != tc.want {
				t.Fatalf("GET %s = %d, want %d; body %s", tc.path, rec.Code, tc.want, rec.Body.String())
			}
		})
	}
}

func TestLeaseAndRenew(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	payload, err := canonicalJSON(sl.Lease)
	if err != nil {
		t.Fatalf("canonicalJSON: %v", err)
	}
	if !f.signer.Verify(payload, sl.Signature) {
		t.Fatal("lease signature did not verify")
	}
	if sl.Lease.ID == "" || sl.Lease.JobKey == "" {
		t.Fatalf("lease missing id/job_key: %+v", sl.Lease)
	}
	if sl.Lease.ShardIndex < 0 || sl.Lease.ShardIndex >= 4 {
		t.Fatalf("shard index %d out of range", sl.Lease.ShardIndex)
	}
	if sl.Lease.ExpiresAtUnix <= 0 {
		t.Fatalf("lease has no expiry: %+v", sl.Lease)
	}

	renewReq := RenewRequest(sl)
	rec := f.post(t, "/renew", renewReq)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /renew = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var renewed SignedLease
	if err := json.Unmarshal(rec.Body.Bytes(), &renewed); err != nil {
		t.Fatalf("decode renew response: %v", err)
	}
	if renewed.Lease.ExpiresAtUnix < sl.Lease.ExpiresAtUnix {
		t.Fatalf("renew moved expiry backwards: %d < %d", renewed.Lease.ExpiresAtUnix, sl.Lease.ExpiresAtUnix)
	}
}

func TestResultSubmissionAndPublicFeeds(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	req := f.result(t, sl, rows(2))
	rec := f.post(t, "/result", req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /result = %d, want 200; body %s", rec.Code, rec.Body.String())
	}
	var accepted ResultResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &accepted); err != nil {
		t.Fatalf("decode result response: %v", err)
	}
	if accepted.Accepted != 2 {
		t.Fatalf("accepted = %d, want 2", accepted.Accepted)
	}

	// The ledger is JSONL and contains the accepted rows for this project only.
	ledgerRec := f.get(t, "/ledger?project="+f.projectID)
	if ledgerRec.Code != http.StatusOK {
		t.Fatalf("GET /ledger = %d", ledgerRec.Code)
	}
	ledgerLines := strings.Split(strings.TrimSpace(ledgerRec.Body.String()), "\n")
	if len(ledgerLines) == 0 {
		t.Fatal("empty ledger")
	}
	foundResult := false
	for _, line := range ledgerLines {
		var ev protocol.LedgerEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("bad ledger line %q: %v", line, err)
		}
		if ev.Kind == "result" && ev.JobKey == sl.Lease.JobKey {
			foundResult = true
		}
	}
	if !foundResult {
		t.Fatal("ledger did not record the accepted result")
	}

	// Metrics are signed, public and carry no private paths or tokens.
	metricsRec := f.get(t, "/metrics?project="+f.projectID)
	if metricsRec.Code != http.StatusOK {
		t.Fatalf("GET /metrics = %d, want 200; body %s", metricsRec.Code, metricsRec.Body.String())
	}
	env := decodeEnvelope(t, metricsRec)
	if !f.signer.Verify(env.Payload, env.Signature) {
		t.Fatal("metrics signature did not verify")
	}
	var metrics Metrics
	if err := json.Unmarshal(env.Payload, &metrics); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	if len(metrics.Projects) == 0 || metrics.Projects[0].RowsAccepted != 2 {
		t.Fatalf("metrics rows accepted = %+v", metrics.Projects)
	}
	body := metricsRec.Body.String()
	for _, forbidden := range []string{f.srv.stateDir, f.srv.cfg.SigningKeyPath, "token", "secret", "alice"} {
		if forbidden != "" && strings.Contains(body, forbidden) {
			t.Fatalf("metrics leaked private value %q: %s", forbidden, body)
		}
	}
}

func TestIdempotentResubmission(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	req := f.result(t, sl, rows(1))
	first := f.post(t, "/result", req)
	if first.Code != http.StatusOK {
		t.Fatalf("first submit = %d, body %s", first.Code, first.Body.String())
	}
	second := f.post(t, "/result", req)
	if second.Code != http.StatusConflict {
		t.Fatalf("duplicate submit = %d, want 409; body %s", second.Code, second.Body.String())
	}
	var body ResultResponse
	if err := json.Unmarshal(second.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode duplicate response: %v", err)
	}
	if !body.Duplicate {
		t.Fatalf("duplicate response missing flag: %+v", body)
	}

	metrics := f.get(t, "/metrics?project="+f.projectID)
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(metrics.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	var m Metrics
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Projects) == 0 || m.Projects[0].RowsAccepted != 1 {
		t.Fatalf("duplicate row was merged: %+v", m.Projects)
	}
}

func TestDuplicateRowInSameSubmissionNoPartialMerge(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	dup := rows(2)
	dup[1].Key = dup[0].Key
	req := f.result(t, sl, dup)
	rec := f.post(t, "/result", req)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate batch = %d, want 409; body %s", rec.Code, rec.Body.String())
	}
	metrics := f.get(t, "/metrics?project="+f.projectID)
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(metrics.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	var m Metrics
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	if len(m.Projects) != 0 || m.TotalRows != 0 {
		t.Fatalf("partial merge happened: %+v", m)
	}
}
