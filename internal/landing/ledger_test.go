package landing

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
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

func TestServerLedgerReadsTheRefusedFunctionsOfItsProjectAndHash(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	hash := strings.Repeat("a", 64)
	var query url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/ledger" {
			t.Errorf("request %s %s", r.Method, r.URL.Path)
		}
		query = r.URL.Query()
		for _, ev := range []protocol.LedgerEvent{
			{Kind: "refused", ProjectID: "demo", ConfigHash: hash, Detail: "demo_00401000 landing check red: progress.py"},
			{Kind: "refused", ProjectID: "demo", ConfigHash: strings.Repeat("b", 64), Detail: "other_hash landing check red"},
			{Kind: "refused", ProjectID: "other", ConfigHash: hash, Detail: "other_project landing check red"},
			{Kind: "verified", ProjectID: "demo", ConfigHash: hash, Detail: "demo_00402000 row"},
		} {
			_ = json.NewEncoder(w).Encode(ev)
		}
	}))
	defer srv.Close()
	sink := &ServerLedger{URL: srv.URL, Project: "demo", ConfigHash: hash, Key: priv, Client: srv.Client()}
	got, err := sink.Refused(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || !got["demo_00401000"] || query.Get("project") != "demo" || query.Get("hash") != hash {
		t.Fatalf("refused = %v, query = %v", got, query)
	}
}

func TestARefusalWrittenToTheRealCoordinatorIsReadBack(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	vpub, vpriv, _ := ed25519.GenerateKey(rand.Reader)
	signer, err := server.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60},
		server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	hash := strings.Repeat("a", 64)
	if err := srv.RegisterFull(server.Registration{ProjectID: "demo", ConfigHash: hash, HashVersion: 2, Repo: "https://example.com/demo",
		BaseCommit: strings.Repeat("b", 40), PublicKey: pub, VerifierKey: vpub, ShardCount: server.DefaultShardCount,
		GeneratorVersions: map[string]string{}}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	defer ts.Close()
	sink := &ServerLedger{URL: ts.URL, Project: "demo", ConfigHash: hash, Key: vpriv, Client: ts.Client()}
	before, err := sink.Refused(context.Background())
	if err != nil || len(before) != 0 {
		t.Fatalf("before = %v, %v", before, err)
	}
	if err := sink.Refuse(context.Background(), "demo_00401000", RefusalReason(&RedError{Command: "progress.py"})); err != nil {
		t.Fatal(err)
	}
	after, err := sink.Refused(context.Background())
	if err != nil || len(after) != 1 || !after["demo_00401000"] {
		t.Fatalf("after = %v, %v", after, err)
	}
}

func TestServerLedgerReadFailsOnAStatusOrAJunkReply(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	for name, handler := range map[string]http.HandlerFunc{
		"status": func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) },
		"junk":   func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("not json")) },
	} {
		srv := httptest.NewServer(handler)
		sink := &ServerLedger{URL: srv.URL, Project: "demo", ConfigHash: strings.Repeat("a", 64), Key: priv, Client: srv.Client()}
		if _, err := sink.Refused(context.Background()); err == nil {
			t.Errorf("%s: accepted", name)
		}
		srv.Close()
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
