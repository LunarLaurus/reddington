package protocol

import "testing"

func TestAVerifiedClaimWithoutASizeSignsTheSameBytesAsBefore(t *testing.T) {
	claim := VerifiedClaim{Project: "p", Hash: "h", Function: "f", RowKey: "k"}
	got, err := CanonicalJSON(claim)
	if err != nil {
		t.Fatal(err)
	}
	// The exact bytes the verifier signed before the size field existed: an old signature must still verify.
	if want := `{"function":"f","hash":"h","project":"p","row_key":"k"}`; string(got) != want {
		t.Fatalf("canonical claim = %s, want %s", got, want)
	}
	claim.Size = 6
	got, _ = CanonicalJSON(claim)
	if want := `{"function":"f","hash":"h","project":"p","row_key":"k","size":6}`; string(got) != want {
		t.Fatalf("canonical claim with a size = %s, want %s", got, want)
	}
}
