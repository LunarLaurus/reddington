package platform

import "testing"

func TestFakeKeyringRoundTrip(t *testing.T) {
	k := NewFakeKeyring()
	if err := k.Set("reddington", "alice", "pat-123"); err != nil {
		t.Fatal(err)
	}
	got, err := k.Get("reddington", "alice")
	if err != nil {
		t.Fatal(err)
	}
	if got != "pat-123" {
		t.Fatalf("got %q", got)
	}
	if _, err := k.Get("reddington", "bob"); err == nil {
		t.Fatal("bob unexpectedly sees alice's secret")
	}
	if err := k.Delete("reddington", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := k.Get("reddington", "alice"); err == nil {
		t.Fatal("deleted secret still readable")
	}
}

func TestOSKeyringSatisfiesInterface(t *testing.T) {
	var _ Keyring = OSKeyring{}
	var _ Keyring = NewFakeKeyring()
}
