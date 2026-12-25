package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

// verifierFixture is a project with a trusted verifier key and one claimed match for fn_a.
func verifierFixture(t *testing.T) (*fixture, ed25519.PrivateKey, string) {
	t.Helper()
	f := newFixture(t)
	vpub, vpriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60}, WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.RegisterFull(Registration{
		ProjectID: f.projectID, ConfigHash: f.configHash, HashVersion: 2, Repo: f.repo, BaseCommit: f.baseCommit,
		PublicKey: f.contributorPub, VerifierKey: vpub, ShardCount: DefaultShardCount, GeneratorVersions: map[string]string{},
	}); err != nil {
		t.Fatal(err)
	}
	f.srv, f.signer = srv, srv.signer
	sl := f.claimFunction(t, "fn_a", 4)
	rows := []protocol.ResultRow{{Name: "b", Key: "k2", Outcome: "match"}}
	if rec := f.post(t, "/result", f.resultWithRows(t, sl, "fn_a", rows)); rec.Code != http.StatusOK {
		t.Fatalf("POST /result = %d", rec.Code)
	}
	return f, vpriv, "k2"
}

func (f *fixture) verified(t *testing.T, priv ed25519.PrivateKey, mutate func(*VerifiedRequest)) *httptest.ResponseRecorder {
	t.Helper()
	claim := protocol.VerifiedClaim{Project: f.projectID, Hash: f.configHash, Function: "fn_a", RowKey: "k2"}
	req := VerifiedRequest{Claim: claim}
	if mutate != nil {
		mutate(&req)
	}
	payload, err := canonicalJSON(req.Claim)
	if err != nil {
		t.Fatal(err)
	}
	req.Signature = ed25519.Sign(priv, payload)
	return f.post(t, "/verified", req)
}

func verifiedEvents(events []protocol.LedgerEvent) []protocol.LedgerEvent {
	var out []protocol.LedgerEvent
	for _, ev := range events {
		if ev.Kind == "verified" {
			out = append(out, ev)
		}
	}
	return out
}

func TestTheTrustedVerifierConfirmsAClaim(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	rec := f.verified(t, vpriv, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":true`) {
		t.Fatalf("POST /verified = %d %s", rec.Code, rec.Body.String())
	}
	got := verifiedEvents(f.srv.LedgerEvents(f.projectID))
	if len(got) != 1 || got[0].Detail != "fn_a k2" || got[0].ProjectID != f.projectID {
		t.Fatalf("verified events = %+v", got)
	}
	// The same confirmation again writes nothing more.
	rec = f.verified(t, vpriv, nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":false`) || len(verifiedEvents(f.srv.LedgerEvents(f.projectID))) != 1 {
		t.Fatalf("a repeat: %d %s", rec.Code, rec.Body.String())
	}
}

func TestOnlyTheVerifierKeyCanConfirm(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]struct {
		priv   ed25519.PrivateKey
		mutate func(*VerifiedRequest)
		status int
	}{
		"another key":                 {other, nil, http.StatusUnauthorized},
		"the contributor's own key":   {f.contributorPriv, nil, http.StatusUnauthorized},
		"a claim nobody made":         {vpriv, func(r *VerifiedRequest) { r.Claim.RowKey = "k9" }, http.StatusNotFound},
		"a function with no claim":    {vpriv, func(r *VerifiedRequest) { r.Claim.Function = "fn_b" }, http.StatusNotFound},
		"an unknown project":          {vpriv, func(r *VerifiedRequest) { r.Claim.Project = "nobody" }, http.StatusNotFound},
		"a bad function":              {vpriv, func(r *VerifiedRequest) { r.Claim.Function = "../x" }, http.StatusBadRequest},
		"a missing row key":           {vpriv, func(r *VerifiedRequest) { r.Claim.RowKey = "" }, http.StatusBadRequest},
		"a hash that is not a digest": {vpriv, func(r *VerifiedRequest) { r.Claim.Hash = "xyz" }, http.StatusBadRequest},
	}
	for name, c := range cases {
		if rec := f.verified(t, c.priv, c.mutate); rec.Code != c.status {
			t.Errorf("%s: status %d, want %d (%s)", name, rec.Code, c.status, rec.Body.String())
		}
	}
	if got := verifiedEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 0 {
		t.Fatalf("refused requests left events: %+v", got)
	}
}

func TestAProjectWithoutAVerifierKeyCannotBeConfirmed(t *testing.T) {
	f := newFixture(t) // registered with no verifier key
	sl := f.claimFunction(t, "fn_a", 4)
	if rec := f.post(t, "/result", f.resultWithRows(t, sl, "fn_a", []protocol.ResultRow{{Name: "b", Key: "k2", Outcome: "match"}})); rec.Code != http.StatusOK {
		t.Fatal(rec.Code)
	}
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if rec := f.verified(t, priv, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
}

func TestTheVerifierKeyComesFromTheServerConfig(t *testing.T) {
	vpub, _, _ := ed25519.GenerateKey(rand.Reader)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	cfg := DefaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.Projects = []ProjectConfig{{
		ProjectID: "p", ConfigHash: strings.Repeat("a", 64), HashVersion: 2, Repo: "https://example.com/p", BaseCommit: strings.Repeat("b", 40),
		PublicKey: base64.StdEncoding.EncodeToString(pub), VerifierPublicKey: base64.StdEncoding.EncodeToString(vpub),
	}}
	srv, err := New(cfg, WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	reg := srv.registrations[registrationKey{ProjectID: "p", ConfigHash: strings.Repeat("a", 64)}]
	if string(reg.VerifierKey) != string(vpub) {
		t.Fatal("the verifier key was not registered")
	}
	cfg.Projects[0].VerifierPublicKey = "not-base64!"
	if _, err := New(cfg, WithSigner(mustSigner(t))); err == nil {
		t.Fatal("a bad verifier key was accepted")
	}
}

func TestTheVerifierMayDeclareTheSizeOfTheConfirmedFunction(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	rec := f.verified(t, vpriv, func(r *VerifiedRequest) { r.Claim.Size = 6 })
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":true`) {
		t.Fatalf("POST /verified = %d %s", rec.Code, rec.Body.String())
	}
	got := verifiedEvents(f.srv.LedgerEvents(f.projectID))
	if len(got) != 1 || got[0].Detail != "fn_a k2 6" {
		t.Fatalf("verified events = %+v, want the detail to carry the size", got)
	}
	// The same confirmation again, with or without a size, writes nothing more.
	for _, size := range []int{0, 6, 9} {
		rec = f.verified(t, vpriv, func(r *VerifiedRequest) { r.Claim.Size = size })
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":false`) || len(verifiedEvents(f.srv.LedgerEvents(f.projectID))) != 1 {
			t.Fatalf("a repeat with size %d: %d %s", size, rec.Code, rec.Body.String())
		}
	}
}

func TestAConfirmationWithoutASizeKeepsTheOldLedgerDetail(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	f.verified(t, vpriv, nil)
	if got := verifiedEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 1 || got[0].Detail != "fn_a k2" {
		t.Fatalf("verified events = %+v", got)
	}
}

func TestAnImpossibleSizeIsRefusedEvenWithAGoodSignature(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	for _, size := range []int{-1, 1<<20 + 1} {
		if rec := f.verified(t, vpriv, func(r *VerifiedRequest) { r.Claim.Size = size }); rec.Code != http.StatusBadRequest {
			t.Errorf("size %d: %d, want 400", size, rec.Code)
		}
	}
	if len(verifiedEvents(f.srv.LedgerEvents(f.projectID))) != 0 {
		t.Fatal("a refused confirmation was recorded")
	}
}
