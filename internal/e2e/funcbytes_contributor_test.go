package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reddington/internal/contributor"
	"reddington/internal/server"
	"reddington/internal/worker"
)

const e2eAdminToken = "0123456789abcdef0123456789abcdef"

// operator approves the next pending connection the way "reddington-server approve" does.
func operator(t *testing.T, h *harness, approve bool) {
	t.Helper()
	call := func(method, path string, body any) []byte {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("Authorization", "Bearer "+e2eAdminToken)
		rec := httptest.NewRecorder()
		h.srv.AdminHandler(e2eAdminToken).ServeHTTP(rec, req)
		return rec.Body.Bytes()
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		var list struct {
			Pending []server.PendingView `json:"pending"`
		}
		_ = json.Unmarshal(call(http.MethodGet, "/admin/connections", nil), &list)
		if len(list.Pending) > 0 {
			p := list.Pending[0]
			if approve {
				call(http.MethodPost, "/admin/approve", map[string]string{"code": p.Code, "fingerprint": p.Fingerprint})
			}
			return
		}
	}
	t.Error("no connection request arrived")
}

// connectedStore connects a contributor identity for the fixture's project into a key file outside the tree.
func connectedStore(t *testing.T, f *funcBytesFixture) (*contributor.Store, string) {
	t.Helper()
	store := &contributor.Store{KeyFile: filepath.Join(t.TempDir(), "contributor.key"), ServerURL: f.h.httpServer.URL}
	c := contributor.Connector{Store: *store, Client: f.h.httpServer.Client(), Out: &bytes.Buffer{}, PollEvery: 5 * time.Millisecond}
	var id string
	var err error
	done := make(chan struct{})
	go func() { defer close(done); id, err = c.Connect(context.Background(), f.projectID, "build box") }()
	operator(t, f.h, true)
	<-done
	if err != nil {
		t.Fatalf("connect: %v", err)
	}
	return store, id
}

func ledgerKinds(f *funcBytesFixture, kind string) []string {
	var out []string
	for _, ev := range f.h.srv.LedgerEvents(f.projectID) {
		if ev.Kind == kind {
			out = append(out, ev.ContributorID)
		}
	}
	return out
}

func TestTheWorkerSignsAsTheConnectedContributorWhenKeysAreRequired(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	f := buildFuncBytesFixture(t, h, []string{"flags"}, funcBytesVerifyCommand, true, "", borlandFiveMoreSets)
	store, id := connectedStore(t, f)
	opts := f.options("flags")
	opts.Contributors = store
	opts.Keys = nil // the project key is not needed: the contributor key signs
	res, err := worker.Run(context.Background(), opts)
	if err != nil {
		t.Fatalf("worker.Run: %v", err)
	}
	if !res.Submitted || len(res.Rows) != 5 || res.ContributorID != id {
		t.Fatalf("submitted %v, %d rows, contributor %q, want 5 rows as %q", res.Submitted, len(res.Rows), res.ContributorID, id)
	}
	for _, kind := range []string{"lease", "result"} {
		for _, who := range ledgerKinds(f, kind) {
			if who != id {
				t.Errorf("a %s event was recorded for %q, want the server-assigned %q (not the --contributor name)", kind, who, id)
			}
		}
	}
	if len(ledgerKinds(f, "lease")) != 1 || len(ledgerKinds(f, "result")) != 5 {
		t.Fatalf("ledger: %d leases, %d results", len(ledgerKinds(f, "lease")), len(ledgerKinds(f, "result")))
	}
}

func TestWithoutAnIdentityTheWorkerStopsBeforeAnyLeaseRequest(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixtureWith(t, h, []string{"flags"}, funcBytesVerifyCommand, true)
	for name, store := range map[string]*contributor.Store{
		"no store":       nil,
		"an empty store": {KeyFile: filepath.Join(t.TempDir(), "none.key"), ServerURL: f.h.httpServer.URL},
	} {
		opts := f.options("flags")
		opts.Contributors = store
		_, err := worker.Run(context.Background(), opts)
		if err == nil || !strings.Contains(err.Error(), "reddington-worker connect") || !strings.Contains(err.Error(), "approve") {
			t.Fatalf("%s: err = %v, want a message that names connect and approve", name, err)
		}
	}
	if got := ledgerKinds(f, "lease"); len(got) != 0 {
		t.Fatalf("a lease was claimed without an identity: %v", got)
	}
}

func TestAKeyFileInsideTheCheckoutIsRefusedBeforeAnyRequestToLease(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixtureWith(t, h, []string{"flags"}, funcBytesVerifyCommand, true)
	opts := f.options("flags")
	opts.Contributors = &contributor.Store{KeyFile: filepath.Join(f.treeDir, ".reddington", "contributor.key"), ServerURL: f.h.httpServer.URL}
	_, err := worker.Run(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "inside the tree") {
		t.Fatalf("err = %v, want a refusal that the key file is inside the tree", err)
	}
	if got := ledgerKinds(f, "lease"); len(got) != 0 {
		t.Fatalf("a lease was claimed: %v", got)
	}
}

func TestARevokedContributorCannotWorkAndNoRowIsAccepted(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixtureWith(t, h, []string{"flags"}, funcBytesVerifyCommand, true)
	store, id := connectedStore(t, f)
	if err := h.srv.RevokeContributor(id); err != nil {
		t.Fatal(err)
	}
	opts := f.options("flags")
	opts.Contributors = store
	_, err := worker.Run(context.Background(), opts)
	if err == nil || !strings.Contains(err.Error(), "403") {
		t.Fatalf("err = %v, want the server's 403", err)
	}
	if got := ledgerKinds(f, "result"); len(got) != 0 {
		t.Fatalf("a result was accepted for a revoked contributor: %v", got)
	}
}

func TestWhenKeysAreNotRequiredTheWorkerKeepsTheSubmissionKeyPath(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	f := newFuncBytesFixtureWith(t, h, []string{"flags"}, funcBytesVerifyCommand, false)
	opts := f.options("flags")
	opts.Contributors = &contributor.Store{KeyFile: filepath.Join(t.TempDir(), "unused.key"), ServerURL: f.h.httpServer.URL}
	res, err := worker.Run(context.Background(), opts)
	if err != nil || !res.Submitted || res.ContributorID != "ada" {
		t.Fatalf("Run: %v, submitted %v, contributor %q: the old path must be unchanged", err, res.Submitted, res.ContributorID)
	}
	for _, who := range ledgerKinds(f, "lease") {
		if who != "ada" {
			t.Errorf("lease recorded for %q", who)
		}
	}
}

func TestAKeyedProjectNeedsNeitherTheProjectKeyNorAContributorName(t *testing.T) {
	t.Setenv("STUBCC_MATCH_SWITCH", "-O1")
	h := newHarness(t)
	f := newFuncBytesFixtureWith(t, h, []string{"flags"}, funcBytesVerifyCommand, true)
	store, id := connectedStore(t, f)
	opts := f.options("flags")
	opts.Contributors, opts.Keys, opts.ContributorID = store, nil, ""
	res, err := worker.Run(context.Background(), opts)
	if err != nil || !res.Submitted || res.ContributorID != id {
		t.Fatalf("Run: %v, submitted %v, contributor %q: want it to work as %q with no project key and no --contributor", err, res.Submitted, res.ContributorID, id)
	}
}

func TestAProjectWithoutTheFlagStillNeedsAContributorNameAndAKey(t *testing.T) {
	h := newHarness(t)
	f := newFuncBytesFixtureWith(t, h, []string{"flags"}, funcBytesVerifyCommand, false)
	opts := f.options("flags")
	opts.Contributors = &contributor.Store{KeyFile: filepath.Join(t.TempDir(), "unused.key"), ServerURL: f.h.httpServer.URL}
	opts.ContributorID = ""
	if _, err := worker.Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "contributor id required") {
		t.Fatalf("err = %v, want 'contributor id required' for a project that does not use contributor keys", err)
	}
	opts = f.options("flags")
	opts.Contributors = &contributor.Store{KeyFile: filepath.Join(t.TempDir(), "unused.key"), ServerURL: f.h.httpServer.URL}
	opts.Keys = nil
	if _, err := worker.Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "submission key") {
		t.Fatalf("err = %v, want 'submission key source required'", err)
	}
	if got := ledgerKinds(f, "lease"); len(got) != 0 {
		t.Fatalf("a lease was claimed: %v", got)
	}
}
