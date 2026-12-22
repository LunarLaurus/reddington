package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

func (f *fixture) giveup(t *testing.T, sl SignedLease, mutate func(*GiveupRequest)) *httptest.ResponseRecorder {
	t.Helper()
	req := GiveupRequest{
		Project: f.projectID, Hash: f.configHash, Function: "fn_a", LeaseID: sl.Lease.ID,
		Reason: "the loop unrolls differently than I can reproduce", ContributorID: "alice",
	}
	if mutate != nil {
		mutate(&req)
	}
	return f.post(t, "/giveup", req)
}

func giveupEvents(events []protocol.LedgerEvent) []protocol.LedgerEvent {
	var out []protocol.LedgerEvent
	for _, ev := range events {
		if ev.Kind == "giveup" {
			out = append(out, ev)
		}
	}
	return out
}

func TestGiveupIsRecordedInTheLedger(t *testing.T) {
	f := newFixture(t)
	sl := f.claimFunction(t, "fn_a", 4)
	closest := strings.Repeat("ab", 32)
	rec := f.giveup(t, sl, func(r *GiveupRequest) { r.ClosestSourceSHA256 = closest })
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":true`) {
		t.Fatalf("POST /giveup = %d %s", rec.Code, rec.Body.String())
	}
	got := giveupEvents(f.srv.LedgerEvents(f.projectID))
	want := "fn_a " + closest + " the loop unrolls differently than I can reproduce"
	if len(got) != 1 || got[0].Detail != want || got[0].ContributorID != "alice" || got[0].JobKey != sl.Lease.JobKey {
		t.Fatalf("giveup events = %+v", got)
	}
	// Without a closest source the slot holds a dash.
	f.giveup(t, sl, nil)
	if got := giveupEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 2 || !strings.HasPrefix(got[1].Detail, "fn_a - the loop") {
		t.Fatalf("events = %+v", got)
	}
}

func TestGiveupRefusesWhatItCannotTrust(t *testing.T) {
	f := newFixture(t)
	sl := f.claimFunction(t, "fn_a", 4)
	cases := map[string]struct {
		mutate func(*GiveupRequest)
		status int
	}{
		"no reason":          {func(r *GiveupRequest) { r.Reason = "" }, http.StatusBadRequest},
		"reason too long":    {func(r *GiveupRequest) { r.Reason = strings.Repeat("x", 201) }, http.StatusBadRequest},
		"control characters": {func(r *GiveupRequest) { r.Reason = "bad\nline" }, http.StatusBadRequest},
		"bad closest hash":   {func(r *GiveupRequest) { r.ClosestSourceSHA256 = "not-a-hash" }, http.StatusBadRequest},
		"bad function":       {func(r *GiveupRequest) { r.Function = "../x" }, http.StatusBadRequest},
		"other function":     {func(r *GiveupRequest) { r.Function = "fn_b" }, http.StatusBadRequest},
		"unknown lease":      {func(r *GiveupRequest) { r.LeaseID = "no-such-lease" }, http.StatusNotFound},
		"unknown project":    {func(r *GiveupRequest) { r.Project = "nobody" }, http.StatusNotFound},
		"missing fields":     {func(r *GiveupRequest) { r.LeaseID = "" }, http.StatusBadRequest},
	}
	for name, c := range cases {
		if rec := f.giveup(t, sl, c.mutate); rec.Code != c.status {
			t.Errorf("%s: status %d, want %d (%s)", name, rec.Code, c.status, rec.Body.String())
		}
	}
	if got := giveupEvents(f.srv.LedgerEvents(f.projectID)); len(got) != 0 {
		t.Fatalf("refused requests left events: %+v", got)
	}
	// A lease that belongs to another project's job cannot be used here.
	plain := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	if rec := f.giveup(t, plain, nil); rec.Code != http.StatusBadRequest {
		t.Errorf("a lease with no function: %d", rec.Code)
	}
}
