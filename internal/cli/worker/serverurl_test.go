package worker

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

// A project config with no server.url and no --server fails preflight with a message that names the overrides.
func TestPreflightWithoutAServerURLNamesTheOverrides(t *testing.T) {
	f := newKeysFixture(t, false)
	data, err := os.ReadFile(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	stripped := strings.Replace(string(data), "url = \"https://coordinator.example.org\"\n", "", 1)
	if stripped == string(data) {
		t.Fatal("fixture no longer carries a server url to strip")
	}
	if err := os.WriteFile(f.configPath, []byte(stripped), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	code := runPreflight(context.Background(), []string{"--config", f.configPath}, &out, &errw, nil, noEnv, f.client)
	msg := errw.String()
	if code != 2 || !strings.Contains(msg, "--server") || !strings.Contains(msg, "REDDINGTON_SERVER") {
		t.Fatalf("exit %d, stderr %q: want 2 and a message that names --server and REDDINGTON_SERVER", code, msg)
	}
	// The same config works once the override is given.
	out.Reset()
	errw.Reset()
	args := []string{"--config", f.configPath, "--server", f.url}
	if code := runPreflight(context.Background(), args, &out, &errw, nil, noEnv, f.client); code != 0 {
		t.Fatalf("with --server: exit %d: %s", code, errw.String())
	}
}
