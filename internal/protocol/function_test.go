package protocol

import (
	"strings"
	"testing"
)

// TestLeaseWithoutFunctionKeepsItsCanonicalBytes pins the exact bytes of a lease that has no
// function. A new optional field must not change them, or every signed lease of an existing
// project would stop verifying.
func TestLeaseWithoutFunctionKeepsItsCanonicalBytes(t *testing.T) {
	lease := Lease{
		ID: "i", JobKey: "j", ProjectID: "p", ConfigHash: "c", Generator: "g",
		ShardIndex: 1, ShardCount: 4, ExpiresAtUnix: 5,
	}
	got, err := CanonicalJSON(lease)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	const want = `{"config_hash":"c","expires_at_unix":5,"generator":"g","id":"i","job_key":"j",` +
		`"project_id":"p","shard_count":4,"shard_index":1}`
	if string(got) != want {
		t.Fatalf("canonical lease changed:\n got %s\nwant %s", got, want)
	}
}

func TestLeaseFunctionIsPartOfTheSignedBytesWhenSet(t *testing.T) {
	lease := Lease{ID: "i", ProjectID: "p", Generator: "g", Function: "ww_0043c8a4"}
	got, err := CanonicalJSON(lease)
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if !strings.Contains(string(got), `"function":"ww_0043c8a4"`) {
		t.Fatalf("function missing from %s", got)
	}
}

func TestResultFunctionIsOmittedWhenEmpty(t *testing.T) {
	got, err := CanonicalJSON(Result{LeaseID: "l", ProjectID: "p"})
	if err != nil {
		t.Fatalf("CanonicalJSON: %v", err)
	}
	if strings.Contains(string(got), "function") {
		t.Fatalf("an empty function must not be written: %s", got)
	}
}
