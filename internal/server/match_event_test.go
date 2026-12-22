package server

import (
	"crypto/ed25519"
	"net/http"
	"testing"

	"reddington/internal/protocol"
)

func (f *fixture) resultWithRows(t *testing.T, sl SignedLease, function string, rows []protocol.ResultRow) ResultRequest {
	t.Helper()
	res := protocol.Result{
		LeaseID: sl.Lease.ID, ProjectID: sl.Lease.ProjectID, ConfigHash: sl.Lease.ConfigHash,
		JobKey: sl.Lease.JobKey, Function: function, ContributorID: "alice", Rows: rows,
	}
	payload, err := canonicalJSON(res)
	if err != nil {
		t.Fatal(err)
	}
	return ResultRequest{Lease: sl.Lease, LeaseSignature: sl.Signature, Result: res, Signature: ed25519.Sign(f.contributorPriv, payload)}
}

func matchEvents(events []protocol.LedgerEvent) []protocol.LedgerEvent {
	var out []protocol.LedgerEvent
	for _, ev := range events {
		if ev.Kind == "match" {
			out = append(out, ev)
		}
	}
	return out
}

func TestAMatchRowOfAFunctionLeaseWritesAMatchEvent(t *testing.T) {
	f := newFixture(t)
	sl := f.claimFunction(t, "fn_a", 4)
	rows := []protocol.ResultRow{
		{Name: "a", Key: "k1", Outcome: "scored"}, {Name: "b", Key: "k2", Outcome: "match"}, {Name: "c", Key: "k3", Outcome: "verified"},
	}
	if rec := f.post(t, "/result", f.resultWithRows(t, sl, "fn_a", rows)); rec.Code != http.StatusOK {
		t.Fatalf("POST /result = %d %s", rec.Code, rec.Body.String())
	}
	got := matchEvents(f.srv.LedgerEvents(f.projectID))
	if len(got) != 2 || got[0].Detail != "fn_a k2" || got[1].Detail != "fn_a k3" || got[0].JobKey != sl.Lease.JobKey || got[0].ProjectID != f.projectID {
		t.Fatalf("match events = %+v", got)
	}
	// The existing result events are unchanged: one per row, detail = the row key.
	var results []string
	for _, ev := range f.srv.LedgerEvents(f.projectID) {
		if ev.Kind == "result" {
			results = append(results, ev.Detail)
		}
	}
	if len(results) != 3 || results[0] != "k1" {
		t.Fatalf("result events = %v", results)
	}
}

func TestNoMatchEventWithoutAFunctionOrAMatch(t *testing.T) {
	f := newFixture(t)
	plain := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	if rec := f.post(t, "/result", f.resultWithRows(t, plain, "", []protocol.ResultRow{{Name: "a", Key: "k1", Outcome: "match"}})); rec.Code != http.StatusOK {
		t.Fatalf("POST /result = %d", rec.Code)
	}
	sl := f.claimFunction(t, "fn_a", 4)
	if rec := f.post(t, "/result", f.resultWithRows(t, sl, "fn_a", []protocol.ResultRow{{Name: "a", Key: "k9", Outcome: "scored"}})); rec.Code != http.StatusOK {
		t.Fatalf("POST /result = %d", rec.Code)
	}
	if got := matchEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 0 {
		t.Fatalf("match events = %+v, want none", got)
	}
}

func TestLedgerEventsFiltersByProjectAndReturnsACopy(t *testing.T) {
	f := newFixture(t)
	f.claimFunction(t, "fn_a", 4)
	all := f.srv.LedgerEvents(f.projectID)
	if len(all) == 0 {
		t.Fatal("no events for the project")
	}
	all[0].Kind = "tampered"
	if again := f.srv.LedgerEvents(f.projectID); again[0].Kind == "tampered" {
		t.Fatal("the accessor returned the server's own slice")
	}
	if other := f.srv.LedgerEvents("another-project"); len(other) != 0 {
		t.Fatalf("events of another project: %+v", other)
	}
}
