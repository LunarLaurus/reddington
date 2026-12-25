package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"reddington/internal/protocol"
)

// signedFixture is a server whose project requires contributor keys, with one approved contributor.
type signedFixture struct {
	*connectFixture
	projectPriv ed25519.PrivateKey
	cPub        ed25519.PublicKey
	cPriv       ed25519.PrivateKey
	id          string
	hash        string
}

func newSignedFixture(t *testing.T, require bool) *signedFixture {
	t.Helper()
	ppub, ppriv, _ := ed25519.GenerateKey(rand.Reader)
	f := &signedFixture{projectPriv: ppriv, hash: strings.Repeat("a", 64)}
	f.connectFixture = &connectFixture{now: time.Date(2026, 5, 1, 12, 0, 0, 0, time.UTC)}
	cfg := Config{
		ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60,
		Projects: []ProjectConfig{{
			ProjectID: "p", ConfigHash: f.hash, HashVersion: 2, Repo: "https://example.com/p", BaseCommit: strings.Repeat("b", 40),
			PublicKey: base64.StdEncoding.EncodeToString(ppub), RequireContributorKeys: require,
		}},
	}
	srv, err := New(cfg, WithSigner(mustSigner(t)), WithClock(func() time.Time { return f.now }))
	if err != nil {
		t.Fatal(err)
	}
	f.srv, f.h = srv, srv.Handler()
	f.cPub, f.cPriv, _ = ed25519.GenerateKey(rand.Reader)
	c, err := srv.addContributor("p", "tester", f.cPub)
	if err != nil {
		t.Fatal(err)
	}
	f.id = c.ID
	return f
}

func (f *signedFixture) leaseReq(priv ed25519.PrivateKey, id string) LeaseRequest {
	req := LeaseRequest{Project: "p", Hash: f.hash, Generator: "flags", ContributorID: id, ShardCount: 4, SignedAtUnix: f.now.Unix()}
	if priv != nil {
		payload, _ := canonicalJSON(req)
		req.Signature = ed25519.Sign(priv, payload)
	}
	return req
}

func (f *signedFixture) lease(t *testing.T, req LeaseRequest) (int, SignedLease) {
	t.Helper()
	rec := f.post(t, "/lease", req)
	var sl SignedLease
	_ = json.Unmarshal(rec.Body.Bytes(), &sl)
	return rec.Code, sl
}

func TestWithTheFlagOffAnUnsignedLeaseStillWorks(t *testing.T) {
	f := newSignedFixture(t, false)
	if code, _ := f.lease(t, f.leaseReq(nil, "anyone")); code != http.StatusOK {
		t.Fatalf("status %d", code)
	}
}

func TestWithTheFlagOnALeaseMustBeSignedByAnApprovedContributor(t *testing.T) {
	f := newSignedFixture(t, true)
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	cases := map[string]struct {
		req  LeaseRequest
		want int
	}{
		"unsigned":           {f.leaseReq(nil, f.id), http.StatusUnauthorized},
		"no id":              {f.leaseReq(f.cPriv, ""), http.StatusUnauthorized},
		"unknown id":         {f.leaseReq(f.cPriv, "ghost-00000000"), http.StatusUnauthorized},
		"someone else's key": {f.leaseReq(otherPriv, f.id), http.StatusUnauthorized},
		"the project key":    {f.leaseReq(f.projectPriv, f.id), http.StatusUnauthorized},
		"the right key":      {f.leaseReq(f.cPriv, f.id), http.StatusOK},
	}
	for name, c := range cases {
		if code, _ := f.lease(t, c.req); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	// A field changed after signing breaks the signature.
	req := f.leaseReq(f.cPriv, f.id)
	req.Generator = "permute"
	if code, _ := f.lease(t, req); code != http.StatusUnauthorized {
		t.Errorf("tampered: %d", code)
	}
	// A request signed long ago, or in the future, is stale.
	for _, skew := range []time.Duration{-6 * time.Minute, 6 * time.Minute} {
		req := LeaseRequest{Project: "p", Hash: f.hash, Generator: "flags", ContributorID: f.id, ShardCount: 4, SignedAtUnix: f.now.Add(skew).Unix()}
		payload, _ := canonicalJSON(req)
		req.Signature = ed25519.Sign(f.cPriv, payload)
		if code, _ := f.lease(t, req); code != http.StatusUnauthorized {
			t.Errorf("skew %v: %d", skew, code)
		}
	}
	// A contributor of another project cannot lease here: the id must belong to this project.
	other, oc := f.srv.addContributorFor(t, "elsewhere")
	if code, _ := f.lease(t, f.leaseReq(other, oc.ID)); code != http.StatusUnauthorized {
		t.Errorf("another project's key: %d", code)
	}
}

// addContributorFor is a test helper returning the private half of a fresh key bound to a second project.
func (s *Server) addContributorFor(t *testing.T, project string) (ed25519.PrivateKey, Contributor) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s.mu.Lock()
	defer s.mu.Unlock()
	c := Contributor{ID: contributorID(project, pub), Project: project, PublicKey: base64.StdEncoding.EncodeToString(pub)}
	s.contributors[c.ID] = c
	return priv, c
}

func TestARevokedContributorIsRefusedAtOnce(t *testing.T) {
	f := newSignedFixture(t, true)
	code, sl := f.lease(t, f.leaseReq(f.cPriv, f.id))
	if code != http.StatusOK {
		t.Fatalf("lease %d", code)
	}
	if err := f.srv.revokeContributor(f.id); err != nil {
		t.Fatal(err)
	}
	if code, _ := f.lease(t, f.leaseReq(f.cPriv, f.id)); code != http.StatusForbidden {
		t.Fatalf("lease after revoke: %d, want 403", code)
	}
	req := f.resultReq(sl, f.cPriv, f.id)
	if rec := f.post(t, "/result", req); rec.Code != http.StatusForbidden {
		t.Fatalf("result after revoke: %d, want 403", rec.Code)
	}
}

func (f *signedFixture) resultReq(sl SignedLease, priv ed25519.PrivateKey, id string) ResultRequest {
	res := protocol.Result{
		LeaseID: sl.Lease.ID, ProjectID: "p", ConfigHash: f.hash, JobKey: sl.Lease.JobKey, ContributorID: id,
		Rows: []protocol.ResultRow{{Name: "c", Key: "k1", Outcome: "improved", Score: 1}},
	}
	payload, _ := canonicalJSON(res)
	return ResultRequest{Lease: sl.Lease, LeaseSignature: sl.Signature, Result: res, Signature: ed25519.Sign(priv, payload)}
}

func TestWithTheFlagOnAResultIsSignedByTheContributorNotTheProject(t *testing.T) {
	f := newSignedFixture(t, true)
	_, sl := f.lease(t, f.leaseReq(f.cPriv, f.id))
	if rec := f.post(t, "/result", f.resultReq(sl, f.projectPriv, f.id)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("project-signed: %d", rec.Code)
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if rec := f.post(t, "/result", f.resultReq(sl, otherPriv, f.id)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong key: %d", rec.Code)
	}
	if rec := f.post(t, "/result", f.resultReq(sl, f.cPriv, "ghost-00000000")); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unknown id: %d", rec.Code)
	}
	if rec := f.post(t, "/result", f.resultReq(sl, f.cPriv, f.id)); rec.Code != http.StatusOK {
		t.Fatalf("contributor-signed: %d %s", rec.Code, rec.Body.String())
	}
}

func TestWithTheFlagOffAResultStillTakesTheProjectKey(t *testing.T) {
	f := newSignedFixture(t, false)
	_, sl := f.lease(t, f.leaseReq(nil, "alice"))
	if rec := f.post(t, "/result", f.resultReq(sl, f.projectPriv, "alice")); rec.Code != http.StatusOK {
		t.Fatalf("project-signed with the flag off: %d %s", rec.Code, rec.Body.String())
	}
}

func TestWithTheFlagOnAGiveupMustBeSigned(t *testing.T) {
	f := newSignedFixture(t, true)
	mk := func(priv ed25519.PrivateKey) GiveupRequest {
		req := GiveupRequest{Project: "p", Hash: f.hash, Function: "fn_a", LeaseID: "nolease", Reason: "stuck", ContributorID: f.id, SignedAtUnix: f.now.Unix()}
		if priv != nil {
			payload, _ := canonicalJSON(req)
			req.Signature = ed25519.Sign(priv, payload)
		}
		return req
	}
	if rec := f.post(t, "/giveup", mk(nil)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned giveup: %d", rec.Code)
	}
	_, otherPriv, _ := ed25519.GenerateKey(rand.Reader)
	if rec := f.post(t, "/giveup", mk(otherPriv)); rec.Code != http.StatusUnauthorized {
		t.Fatalf("wrong-key giveup: %d", rec.Code)
	}
	// A good signature passes authentication and reaches the lease check.
	if rec := f.post(t, "/giveup", mk(f.cPriv)); rec.Code != http.StatusNotFound {
		t.Fatalf("signed giveup: %d, want 404 unknown_lease", rec.Code)
	}
}

func TestTheFlagComesFromTheProjectConfig(t *testing.T) {
	var pc ProjectConfig
	if err := json.Unmarshal([]byte(`{"project_id":"p","require_contributor_keys":true}`), &pc); err != nil || !pc.RequireContributorKeys {
		t.Fatalf("%+v %v", pc, err)
	}
	f := newSignedFixture(t, true)
	reg, _ := f.srv.registrationForLocked("p")
	if !reg.RequireContributorKeys {
		t.Fatal("the registration lost the flag")
	}
}

func TestTheProjectDirectoryTellsAnAgentWhetherKeysAreRequired(t *testing.T) {
	for _, require := range []bool{false, true} {
		f := newSignedFixture(t, require)
		rec := f.get(t, "/projects")
		var list []PublicProject
		if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || len(list) != 1 || list[0].RequireContributorKeys != require {
			t.Fatalf("require=%v: %s (%v)", require, rec.Body.String(), err)
		}
		if !require && strings.Contains(rec.Body.String(), "require_contributor_keys") {
			t.Error("the field appears for a project that does not set it")
		}
	}
}

func (f *signedFixture) get(t *testing.T, path string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	f.h.ServeHTTP(rec, req)
	return rec
}

// second connects another contributor to the project and returns its id and private key.
func (f *signedFixture) second(t *testing.T) (string, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	c, err := f.srv.addContributor("p", "second", pub)
	if err != nil {
		t.Fatal(err)
	}
	return c.ID, priv
}

func TestAResultForSomeoneElsesLeaseIsRefusedEvenWithAValidKey(t *testing.T) {
	f := newSignedFixture(t, true)
	otherID, otherPriv := f.second(t)
	_, sl := f.lease(t, f.leaseReq(f.cPriv, f.id)) // the lease belongs to the first contributor
	if rec := f.post(t, "/result", f.resultReq(sl, otherPriv, otherID)); rec.Code != http.StatusForbidden {
		t.Fatalf("a result signed by another contributor's valid key: %d %s, want 403", rec.Code, rec.Body.String())
	}
	if rec := f.post(t, "/result", f.resultReq(sl, f.cPriv, f.id)); rec.Code != http.StatusOK {
		t.Fatalf("the lease holder's own result: %d %s", rec.Code, rec.Body.String())
	}
}

func TestAGiveupForSomeoneElsesLeaseIsRefusedEvenWithAValidKey(t *testing.T) {
	f := newSignedFixture(t, true)
	otherID, otherPriv := f.second(t)
	req := LeaseRequest{Project: "p", Hash: f.hash, Generator: "author", Function: "fn_a", ContributorID: f.id, ShardCount: 1, SignedAtUnix: f.now.Unix()}
	payload, _ := canonicalJSON(req)
	req.Signature = ed25519.Sign(f.cPriv, payload)
	code, sl := f.lease(t, req)
	if code != http.StatusOK {
		t.Fatalf("lease %d", code)
	}
	give := func(id string, priv ed25519.PrivateKey) int {
		g := GiveupRequest{Project: "p", Hash: f.hash, Function: "fn_a", LeaseID: sl.Lease.ID, Reason: "stuck", ContributorID: id, SignedAtUnix: f.now.Unix()}
		raw, _ := canonicalJSON(g)
		g.Signature = ed25519.Sign(priv, raw)
		return f.post(t, "/giveup", g).Code
	}
	if got := give(otherID, otherPriv); got != http.StatusForbidden {
		t.Fatalf("another contributor's giveup: %d, want 403", got)
	}
	if got := give(f.id, f.cPriv); got != http.StatusOK {
		t.Fatalf("the holder's giveup: %d", got)
	}
}

func TestADifferentKeyForAnExistingIDIsRefusedNeverRebound(t *testing.T) {
	f := newSignedFixture(t, true)
	original, _ := f.srv.contributor(f.id)
	attacker, _, _ := ed25519.GenerateKey(rand.Reader)
	// Force the collision: the attacker's key maps to the id the first contributor already holds.
	f.srv.mu.Lock()
	f.srv.contributors[contributorID("p", attacker)] = Contributor{
		ID: contributorID("p", attacker), Project: "p", Label: "victim", PublicKey: original.PublicKey, Fingerprint: original.Fingerprint,
	}
	f.srv.mu.Unlock()
	if _, err := f.srv.addContributor("p", "attacker", attacker); err == nil || !strings.Contains(err.Error(), "collision") {
		t.Fatalf("a second key for a held id: %v, want a collision refusal", err)
	}
	if got, _ := f.srv.contributor(contributorID("p", attacker)); got.PublicKey != original.PublicKey || got.Label != "victim" {
		t.Fatalf("the held identity was rebound: %+v", got)
	}
}

func TestARefusedApprovalLeavesTheRequestPendingAndNothingApproved(t *testing.T) {
	f := newConnectFixture(t)
	reply, pub := f.connect(t, "attacker")
	id := contributorID("p", pub)
	other := newKey(t)
	// Someone else already holds the id this request would get.
	f.srv.mu.Lock()
	f.srv.contributors[id] = Contributor{ID: id, Project: "p", Label: "victim", PublicKey: base64.StdEncoding.EncodeToString(other), Fingerprint: fingerprint(other)}
	f.srv.mu.Unlock()
	if _, err := f.srv.approveConnection(reply.Code); err == nil || !strings.Contains(err.Error(), "collision") {
		t.Fatalf("approve: %v, want a collision refusal", err)
	}
	if got := f.srv.pendingConnections(); len(got) != 1 || got[0].Code != reply.Code {
		t.Fatalf("the refused request left the pending list: %+v", got)
	}
	if code, _ := f.poll(t, reply.PollToken); code != http.StatusAccepted {
		t.Fatalf("poll after a refused approval: %d, want 202 (still waiting, nothing issued)", code)
	}
	if c, _ := f.srv.contributor(id); c.Label != "victim" || c.PublicKey != base64.StdEncoding.EncodeToString(other) {
		t.Fatalf("the held contributor was changed: %+v", c)
	}
}

func TestAServerRestartForgetsLeasesAndTheirOwnersTogether(t *testing.T) {
	// Leases live in memory only, and so does the record of who holds each one, so a restart cannot leave a lease
	// without its owner: the old lease is simply unknown, never "not yours".
	f := newSignedFixture(t, true)
	_, sl := f.lease(t, f.leaseReq(f.cPriv, f.id))
	cfg := contributorConfig(t, f.srv.StateDir())
	cfg.Projects[0].ConfigHash, cfg.Projects[0].RequireContributorKeys = f.hash, true
	cfg.Projects[0].PublicKey = base64.StdEncoding.EncodeToString(f.projectPriv.Public().(ed25519.PublicKey))
	again, err := New(cfg, WithSigner(f.srv.signer), WithClock(func() time.Time { return f.now }))
	if err != nil {
		t.Fatal(err)
	}
	h := again.Handler()
	post := func(path string, v any) int {
		raw, _ := json.Marshal(v)
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(string(raw)))
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	if code := post("/result", f.resultReq(sl, f.cPriv, f.id)); code != http.StatusNotFound {
		t.Fatalf("a result for a lease from before the restart: %d, want 404 unknown_lease (not 403 lease_not_yours)", code)
	}
	// A new lease after the restart works and is owned again.
	req := f.leaseReq(f.cPriv, f.id)
	if code := post("/lease", req); code != http.StatusOK {
		t.Fatalf("a lease after the restart: %d", code)
	}
}
