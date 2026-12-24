package landing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
	"reddington/internal/server"
)

func TestServerLedgerSignsTheRefusalWithTheVerifierKey(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	var got server.RefusedRequest
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/refused" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
		_, _ = w.Write([]byte(`{"recorded":true}`))
	}))
	defer srv.Close()
	hash := strings.Repeat("a", 64)
	sink := &ServerLedger{URL: srv.URL, Project: "demo", ConfigHash: hash, Key: priv, Client: srv.Client()}
	if err := sink.Refuse(context.Background(), "demo_00401000", "landing check red: progress.py"); err != nil {
		t.Fatal(err)
	}
	want := protocol.RefusedClaim{Project: "demo", Hash: hash, Function: "demo_00401000", Reason: "landing check red: progress.py"}
	if got.Claim != want {
		t.Fatalf("claim = %+v", got.Claim)
	}
	payload, err := protocol.CanonicalJSON(got.Claim)
	if err != nil || !ed25519.Verify(pub, payload, got.Signature) {
		t.Fatalf("the signature does not verify under the verifier key: %v", err)
	}
}

func TestServerLedgerReportsTheStatusAndNothingElse(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("secret-body"))
	}))
	defer srv.Close()
	sink := &ServerLedger{URL: srv.URL, Project: "demo", ConfigHash: strings.Repeat("a", 64), Key: priv, Client: srv.Client()}
	err := sink.Refuse(context.Background(), "demo_00401000", "landing check red: x")
	if err == nil || !strings.Contains(err.Error(), "401") || strings.Contains(err.Error(), "secret-body") {
		t.Fatalf("error = %v", err)
	}
}

func TestServerLedgerFailsClosedOnBadSetup(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for name, s := range map[string]*ServerLedger{
		"no url":     {Project: "demo", ConfigHash: strings.Repeat("a", 64), Key: priv},
		"no project": {URL: "http://127.0.0.1:1", ConfigHash: strings.Repeat("a", 64), Key: priv},
		"no hash":    {URL: "http://127.0.0.1:1", Project: "demo", Key: priv},
		"no key":     {URL: "http://127.0.0.1:1", Project: "demo", ConfigHash: strings.Repeat("a", 64)},
	} {
		if err := s.Refuse(context.Background(), "f", "r"); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRefusalReasonsAreOneShortLineOfPublicText(t *testing.T) {
	if got := RefusalReason(&RedError{Command: "progress.py", Output: "C:\\secret\\path"}); got != "landing check red: progress.py" {
		t.Fatalf("reason = %q", got)
	}
	if got := RefusalReason(nil); got != "landing check red" {
		t.Fatalf("reason = %q", got)
	}
}
