package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

func TestRegisterValidation(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	valid := Registration{
		ProjectID:   "project-a",
		ConfigHash:  strings.Repeat("a", 64),
		HashVersion: 2,
		Repo:        "https://example.com/a",
		BaseCommit:  strings.Repeat("b", 40),
		PublicKey:   pub,
	}
	cases := []struct {
		name string
		mut  func(*Registration)
	}{
		{"empty project id", func(r *Registration) { r.ProjectID = "" }},
		{"unsafe project id", func(r *Registration) { r.ProjectID = "../escape" }},
		{"bad config hash", func(r *Registration) { r.ConfigHash = "abc" }},
		{"bad base commit", func(r *Registration) { r.BaseCommit = "xyz" }},
		{"missing repo", func(r *Registration) { r.Repo = "" }},
		{"non-http repo", func(r *Registration) { r.Repo = "file:///etc/passwd" }},
		{"short public key", func(r *Registration) { r.PublicKey = pub[:8] }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir()}
			srv, err := New(cfg, WithSigner(mustSigner(t)))
			if err != nil {
				t.Fatal(err)
			}
			r := valid
			tc.mut(&r)
			if err := srv.RegisterFull(r); err == nil {
				t.Fatalf("RegisterFull accepted %s", tc.name)
			}
		})
	}
}

func TestRegisterDuplicateIdempotentThenConflict(t *testing.T) {
	f := newFixture(t)
	// Identical data is idempotent.
	if err := f.srv.Register(f.projectID, f.configHash, f.repo, f.baseCommit, f.contributorPub); err != nil {
		t.Fatalf("idempotent re-register failed: %v", err)
	}
	// A different repo/hash pairing must fail closed.
	if err := f.srv.Register(f.projectID, f.configHash, "https://example.com/other", f.baseCommit, f.contributorPub); err == nil {
		t.Fatal("conflicting registration was accepted")
	}
	if err := f.srv.Register(f.projectID, strings.Repeat("c", 64), f.repo, f.baseCommit, f.contributorPub); err != nil {
		t.Fatalf("second generation should register independently: %v", err)
	}
}

func TestLedgerPersistsAcrossRestart(t *testing.T) {
	f := newFixture(t)
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	rec := f.post(t, "/result", f.result(t, sl, rows(1)))
	if rec.Code != http.StatusOK {
		t.Fatalf("submit = %d", rec.Code)
	}

	// A fresh server over the same state dir must reload the JSONL ledger.
	restarted, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: f.srv.stateDir}, WithSigner(f.signer))
	if err != nil {
		t.Fatalf("restart: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/ledger", nil)
	w := httptest.NewRecorder()
	restarted.Handler().ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("ledger after restart = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), sl.Lease.JobKey) {
		t.Fatalf("ledger did not survive restart: %s", w.Body.String())
	}
	var count int
	for _, line := range strings.Split(strings.TrimSpace(w.Body.String()), "\n") {
		var ev protocol.LedgerEvent
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("bad ledger line %q: %v", line, err)
		}
		count++
	}
	if count < 3 {
		t.Fatalf("expected register/lease/result events, got %d", count)
	}
}

func mustSigner(t *testing.T) Signer {
	t.Helper()
	s, err := GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	return s
}
