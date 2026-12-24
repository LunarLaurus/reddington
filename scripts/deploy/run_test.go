package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheHostnameIsRequiredAndHasNoBuiltInValue(t *testing.T) {
	t.Setenv("REDDINGTON_TUNNEL_HOSTNAME", "")
	path := filepath.Join(t.TempDir(), "config.yml")
	var out, errOut bytes.Buffer
	if code := run([]string{"--write-config", path}, &out, &errOut); code != 2 || !strings.Contains(errOut.String(), "--hostname") {
		t.Fatalf("exit %d, stderr %q", code, errOut.String())
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("nothing may be written without a hostname")
	}
}

func TestTheHostnameComesFromAFlagOrTheEnvironment(t *testing.T) {
	t.Setenv("REDDINGTON_TUNNEL_HOSTNAME", "from-env.example.org")
	path := filepath.Join(t.TempDir(), "config.yml")
	var out, errOut bytes.Buffer
	if code := run([]string{"--write-config", path}, &out, &errOut); code != 0 {
		t.Fatalf("exit %d: %s", code, errOut.String())
	}
	raw, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(raw), "hostname: from-env.example.org") {
		t.Fatalf("%q, %v", raw, err)
	}
}
