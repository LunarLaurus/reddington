package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

func (f *fixture) refused(t *testing.T, priv ed25519.PrivateKey, mutate func(*RefusedRequest)) *httptest.ResponseRecorder {
	t.Helper()
	claim := protocol.RefusedClaim{Project: f.projectID, Hash: f.configHash, Function: "fn_a", Reason: "landing check red: progress.py"}
	req := RefusedRequest{Claim: claim}
	if mutate != nil {
		mutate(&req)
	}
	payload, err := canonicalJSON(req.Claim)
	if err != nil {
		t.Fatal(err)
	}
	req.Signature = ed25519.Sign(priv, payload)
	return f.post(t, "/refused", req)
}

func refusedEvents(events []protocol.LedgerEvent) []protocol.LedgerEvent {
	var out []protocol.LedgerEvent
	for _, ev := range events {
		if ev.Kind == "refused" {
			out = append(out, ev)
		}
	}
	return out
}

func TestTheVerifierRecordsARefusedFunctionWithoutAnEarlierClaim(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	rec := f.refused(t, vpriv, func(r *RefusedRequest) { r.Claim.Function = "fn_never_claimed" })
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":true`) {
		t.Fatalf("POST /refused = %d %s", rec.Code, rec.Body.String())
	}
	got := refusedEvents(f.srv.LedgerEvents(f.projectID))
	if len(got) != 1 || got[0].Detail != "fn_never_claimed landing check red: progress.py" || got[0].ContributorID != "" {
		t.Fatalf("refused events = %+v", got)
	}
	// The same refusal again writes nothing more.
	rec = f.refused(t, vpriv, func(r *RefusedRequest) { r.Claim.Function = "fn_never_claimed" })
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":false`) ||
		len(refusedEvents(f.srv.LedgerEvents(f.projectID))) != 1 {
		t.Fatalf("a repeat: %d %s", rec.Code, rec.Body.String())
	}
}

func TestARefusalDoesNotConfirmAFunction(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	f.refused(t, vpriv, nil)
	if got := verifiedEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 0 {
		t.Fatalf("a refusal wrote a confirmation: %+v", got)
	}
}

func TestOnlyTheVerifierKeyCanRefuse(t *testing.T) {
	f, vpriv, _ := verifierFixture(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]struct {
		priv   ed25519.PrivateKey
		mutate func(*RefusedRequest)
		status int
	}{
		"another key":               {other, nil, http.StatusUnauthorized},
		"the contributor's own key": {f.contributorPriv, nil, http.StatusUnauthorized},
		"an unknown project":        {vpriv, func(r *RefusedRequest) { r.Claim.Project = "nobody" }, http.StatusNotFound},
		"a bad function":            {vpriv, func(r *RefusedRequest) { r.Claim.Function = "../x" }, http.StatusBadRequest},
		"a missing reason":          {vpriv, func(r *RefusedRequest) { r.Claim.Reason = "" }, http.StatusBadRequest},
		"a reason with a newline":   {vpriv, func(r *RefusedRequest) { r.Claim.Reason = "a\nb" }, http.StatusBadRequest},
		"a reason over the limit":   {vpriv, func(r *RefusedRequest) { r.Claim.Reason = strings.Repeat("x", 201) }, http.StatusBadRequest},
		"a hash that is no digest":  {vpriv, func(r *RefusedRequest) { r.Claim.Hash = "xyz" }, http.StatusBadRequest},
	}
	for name, c := range cases {
		if rec := f.refused(t, c.priv, c.mutate); rec.Code != c.status {
			t.Errorf("%s: status %d, want %d (%s)", name, rec.Code, c.status, rec.Body.String())
		}
	}
	if got := refusedEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 0 {
		t.Fatalf("refused requests left events: %+v", got)
	}
}

func TestAProjectWithoutAVerifierKeyCannotRecordARefusal(t *testing.T) {
	f := newFixture(t) // registered with no verifier key
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	if rec := f.refused(t, priv, nil); rec.Code != http.StatusForbidden {
		t.Fatalf("status %d, want 403", rec.Code)
	}
}

func TestAnUnsignedRefusalIsRefused(t *testing.T) {
	f, _, _ := verifierFixture(t)
	claim := protocol.RefusedClaim{Project: f.projectID, Hash: f.configHash, Function: "fn_a", Reason: "landing check red: progress.py"}
	for name, sig := range map[string][]byte{"no signature": nil, "a short signature": []byte("x"), "a zero signature": make([]byte, ed25519.SignatureSize)} {
		if rec := f.post(t, "/refused", RefusedRequest{Claim: claim, Signature: sig}); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s: status %d, want 401", name, rec.Code)
		}
	}
	if got := refusedEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 0 {
		t.Fatalf("an unsigned refusal was recorded: %+v", got)
	}
}
