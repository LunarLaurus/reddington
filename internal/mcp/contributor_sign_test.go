package mcp

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/platform"
	"reddington/internal/protocol"
)

// packetStub answers /packet the way a kit-serving coordinator would and leaves every other route to the real server.
func packetStub(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == "/packet" {
			_, _ = w.Write([]byte(`{"project":"ww","function":"fn_a","source":"src/fn_a.cpp","address":"0x00401000","size":6,"flags":"-3"}`))
			return
		}
		next.ServeHTTP(w, req)
	})
}

type signedRig struct {
	r      *realServer
	b      *HTTPBackend
	ring   *platform.FakeKeyring
	id     string
	scorer *recordingScorer
}

// newSignedRig starts a real server and a bridge. When connect is true the bridge's person has gone through the device code.
func newSignedRig(t *testing.T, require, connect bool) *signedRig {
	t.Helper()
	r := newRealServer(t, require, packetStub)
	ring := platform.NewFakeKeyring()
	rig := &signedRig{r: r, ring: ring, scorer: &recordingScorer{outcome: "match"}}
	if connect {
		var out strings.Builder
		c := Connector{Store: ContributorStore{Keyring: ring, ServerURL: r.http.URL}, Client: r.http.Client(), PollEvery: 5_000_000, Out: &out}
		done := make(chan struct{})
		go func() {
			defer close(done)
			id, err := c.Connect(t.Context(), "ww", "ada's laptop")
			if err != nil {
				t.Errorf("connect: %v", err)
			}
			rig.id = id
		}()
		r.decide(t, true)
		<-done
	}
	tree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "src", "fn_a.cpp"), []byte("// 0x00401000 OPEN flags=-3 size=6\nvoid fn_a() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rig.b = &HTTPBackend{
		Client: r.http.Client(), ServerURL: r.http.URL, Identity: "ada@example.com", ServerKey: r.serverKey,
		Contributors: &ContributorStore{Keyring: ring, ServerURL: r.http.URL},
		Scoring: &Scoring{
			TreeDir: tree,
			Base:    func(string) (map[string][]byte, error) { return map[string][]byte{"README": []byte("tree")}, nil },
			Scorer:  func(string, string, protocol.RunData) (Scorer, error) { return rig.scorer, nil },
		},
	}
	return rig
}

func (g *signedRig) claim(t *testing.T) (string, error) {
	t.Helper()
	got, err := g.b.Call("claim", map[string]any{"project": "ww", "function": "fn_a", "generator": "author"})
	if err != nil {
		return "", err
	}
	return gotJSON(t, got), nil
}

// leaseID is the id of a lease the bridge holds.
func (g *signedRig) leaseID(t *testing.T) string {
	t.Helper()
	for id := range g.b.held {
		return id
	}
	t.Fatal("no lease held")
	return ""
}

func (g *signedRig) ledgerContributors(kind string) []string {
	var out []string
	for _, ev := range g.r.srv.LedgerEvents("ww") {
		if ev.Kind == kind {
			out = append(out, ev.ContributorID)
		}
	}
	return out
}

func TestWhenKeysAreRequiredClaimSubmitAndGiveupAreSignedWithTheContributorKey(t *testing.T) {
	g := newSignedRig(t, true, true)
	if _, err := g.claim(t); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if got := g.ledgerContributors("lease"); len(got) != 1 || got[0] != g.id {
		t.Fatalf("the lease was recorded for %v, want the server-assigned %q", got, g.id)
	}
	got, err := g.b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": g.leaseID(t)})
	if err != nil || !strings.Contains(gotJSON(t, got), `"accepted":1`) {
		t.Fatalf("submit = %v, %v", got, err)
	}
	// A second claim, then a giveup.
	if _, err := g.claim(t); err != nil {
		t.Fatalf("second claim: %v", err)
	}
	for id := range g.b.held {
		if _, err := g.b.Call("giveup", map[string]any{"project": "ww", "function": "fn_a", "lease_id": id, "reason": "stuck"}); err != nil {
			t.Fatalf("giveup: %v", err)
		}
		break
	}
	if got := g.ledgerContributors("giveup"); len(got) != 1 || got[0] != g.id {
		t.Fatalf("giveup recorded for %v", got)
	}
}

func TestWhenKeysAreRequiredAndTheBridgeHasNoIdentityItSaysToConnect(t *testing.T) {
	g := newSignedRig(t, true, false)
	_, err := g.claim(t)
	if err == nil || !strings.Contains(err.Error(), "reddington-mcp connect") {
		t.Fatalf("err = %v", err)
	}
	if got := g.ledgerContributors("lease"); len(got) != 0 {
		t.Fatalf("a request was sent without an identity: %v", got)
	}
}

func TestWhenKeysAreNotRequiredTheBridgeKeepsItsOldBehaviour(t *testing.T) {
	g := newSignedRig(t, false, true)
	g.b.Keys = fixedKey{g.r.projectPriv}
	if _, err := g.claim(t); err != nil {
		t.Fatalf("claim: %v", err)
	}
	if got := g.ledgerContributors("lease"); len(got) != 1 || got[0] != "ada@example.com" {
		t.Fatalf("the lease was recorded for %v, want the plain identity", got)
	}
	got, err := g.b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": g.leaseID(t)})
	if err != nil || !strings.Contains(gotJSON(t, got), `"accepted":1`) {
		t.Fatalf("submit signed with the project key = %v, %v", got, err)
	}
}

func TestARevokedContributorIsRefusedByTheServerThroughTheBridge(t *testing.T) {
	g := newSignedRig(t, true, true)
	if code, _ := g.r.admin(t, http.MethodPost, "/admin/revoke", map[string]string{"contributor_id": g.id}); code != http.StatusOK {
		t.Fatalf("revoke %d", code)
	}
	if _, err := g.claim(t); err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want the server's 403", err)
	}
}

func TestTheContributorKeyIsEnoughToSubmitWithNoProjectKeySource(t *testing.T) {
	g := newSignedRig(t, true, true)
	g.b.Keys = nil
	if _, err := g.claim(t); err != nil {
		t.Fatal(err)
	}
	if _, err := g.b.Call("submit", map[string]any{"project": "ww", "function": "fn_a", "lease_id": g.leaseID(t)}); err != nil {
		t.Fatalf("submit: %v", err)
	}
}
