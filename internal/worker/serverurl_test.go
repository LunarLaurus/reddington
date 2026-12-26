package worker

import (
	"strings"
	"testing"
)

// With no url in the config and no override, the error names the ways to set one.
func TestNoServerURLNamesTheOverrides(t *testing.T) {
	_, err := normalizeServerURL("", false)
	if err == nil {
		t.Fatal("an empty server URL must be refused")
	}
	for _, want := range []string{"--server", "REDDINGTON_SERVER"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q must name %s", err, want)
		}
	}
}

// An override given by the caller is accepted.
func TestServerURLOverrideIsAccepted(t *testing.T) {
	got, err := normalizeServerURL("https://coordinator.example.org/", false)
	if err != nil || got != "https://coordinator.example.org" {
		t.Fatalf("got %q, %v", got, err)
	}
}
