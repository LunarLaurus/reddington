package server

import (
	"crypto/ed25519"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

func decodeJSONBody(b []byte, v any) error { return json.Unmarshal(b, v) }

func TestJobKeyForWithoutFunctionIsTheOldKey(t *testing.T) {
	old := jobKey("p", strings.Repeat("a", 64), "permute", 3, 8)
	if got := jobKeyFor("p", strings.Repeat("a", 64), "permute", "", 3, 8); got != old {
		t.Fatalf("a function-less key changed: %s vs %s", got, old)
	}
	a := jobKeyFor("p", strings.Repeat("a", 64), "permute", "fn_a", 3, 8)
	b := jobKeyFor("p", strings.Repeat("a", 64), "permute", "fn_b", 3, 8)
	if a == old || b == old || a == b {
		t.Fatalf("function must change the key: old %s a %s b %s", old, a, b)
	}
}

func TestValidFunction(t *testing.T) {
	for _, ok := range []string{"ww_0043c8a4", "f", "A1.b-c_d", strings.Repeat("x", 64)} {
		if !validFunction(ok) {
			t.Errorf("%q should be valid", ok)
		}
	}
	for _, bad := range []string{"", "../x", "a b", "a/b", "-lead", ".lead", "a\x00b", strings.Repeat("x", 65), "a;b"} {
		if validFunction(bad) {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func (f *fixture) claimFunction(t *testing.T, function string, shardCount int) SignedLease {
	t.Helper()
	rec := f.post(t, "/lease", LeaseRequest{
		Project: f.projectID, Hash: f.configHash, Generator: "permute", Function: function,
		ContributorID: "alice", ShardCount: shardCount,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /lease = %d, body %s", rec.Code, rec.Body.String())
	}
	var sl SignedLease
	if err := decodeJSONBody(rec.Body.Bytes(), &sl); err != nil {
		t.Fatalf("decode lease response: %v", err)
	}
	return sl
}

func TestLeaseCarriesItsFunctionAndKeepsASequencePerFunction(t *testing.T) {
	f := newFixture(t)
	a1 := f.claimFunction(t, "fn_a", 4)
	a2 := f.claimFunction(t, "fn_a", 4)
	b1 := f.claimFunction(t, "fn_b", 4)
	if a1.Lease.Function != "fn_a" || b1.Lease.Function != "fn_b" {
		t.Fatalf("functions not carried: %q %q", a1.Lease.Function, b1.Lease.Function)
	}
	if a1.Lease.ShardIndex != 0 || a2.Lease.ShardIndex != 1 {
		t.Fatalf("fn_a shards = %d, %d, want 0, 1", a1.Lease.ShardIndex, a2.Lease.ShardIndex)
	}
	if b1.Lease.ShardIndex != 0 {
		t.Fatalf("fn_b must start its own sequence at 0, got %d", b1.Lease.ShardIndex)
	}
	if a1.Lease.JobKey == b1.Lease.JobKey {
		t.Fatalf("two functions on shard 0 share a job key %s", a1.Lease.JobKey)
	}
	plain := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	if plain.Lease.Function != "" {
		t.Fatalf("a request without a function got %q", plain.Lease.Function)
	}
}

func TestLeaseWithoutFunctionDoesNotWriteTheField(t *testing.T) {
	f := newFixture(t)
	rec := f.post(t, "/lease", LeaseRequest{Project: f.projectID, Hash: f.configHash, Generator: "permute", ContributorID: "a"})
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /lease = %d", rec.Code)
	}
	var sl SignedLease
	if err := decodeJSONBody(rec.Body.Bytes(), &sl); err != nil {
		t.Fatal(err)
	}
	payload, err := canonicalJSON(sl.Lease)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(payload), "function") {
		t.Fatalf("a ROM lease must not carry a function field: %s", payload)
	}
	if !f.signer.Verify(payload, sl.Signature) {
		t.Fatalf("the signature no longer verifies the lease bytes")
	}
}

func TestLeaseRejectsABadFunctionName(t *testing.T) {
	f := newFixture(t)
	for _, bad := range []string{"../x", "a b", "a/b", strings.Repeat("x", 65)} {
		rec := f.post(t, "/lease", LeaseRequest{
			Project: f.projectID, Hash: f.configHash, Generator: "permute", Function: bad, ContributorID: "a",
		})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "bad_function") {
			t.Errorf("function %q: status %d body %s", bad, rec.Code, rec.Body.String())
		}
	}
}

func (f *fixture) resultWithFunction(t *testing.T, sl SignedLease, function string) ResultRequest {
	t.Helper()
	res := protocol.Result{
		LeaseID: sl.Lease.ID, ProjectID: sl.Lease.ProjectID, ConfigHash: sl.Lease.ConfigHash,
		JobKey: sl.Lease.JobKey, Function: function, ContributorID: "alice", Rows: rows(1),
	}
	payload, err := canonicalJSON(res)
	if err != nil {
		t.Fatalf("canonicalJSON: %v", err)
	}
	return ResultRequest{
		Lease: sl.Lease, LeaseSignature: sl.Signature, Result: res,
		Signature: ed25519.Sign(f.contributorPriv, payload),
	}
}

func TestResultMustCarryTheFunctionOfItsLease(t *testing.T) {
	f := newFixture(t)
	sl := f.claimFunction(t, "fn_a", 4)

	if rec := f.post(t, "/result", f.resultWithFunction(t, sl, "")); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "mismatched_lease") {
		t.Fatalf("a result with no function: status %d body %s", rec.Code, rec.Body.String())
	}
	if rec := f.post(t, "/result", f.resultWithFunction(t, sl, "fn_b")); rec.Code != http.StatusBadRequest ||
		!strings.Contains(rec.Body.String(), "mismatched_lease") {
		t.Fatalf("a result for another function: status %d body %s", rec.Code, rec.Body.String())
	}
	if rec := f.post(t, "/result", f.resultWithFunction(t, sl, "fn_a")); rec.Code != http.StatusOK {
		t.Fatalf("the matching function: status %d body %s", rec.Code, rec.Body.String())
	}
}
