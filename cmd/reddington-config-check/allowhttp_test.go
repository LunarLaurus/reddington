package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAllowHTTPAcceptsAPrivateHTTPServerURL(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "internal", "config", "testdata", "widget-workshop.toml"))
	if err != nil {
		t.Fatal(err)
	}
	var url string
	for _, line := range strings.Split(string(src), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "url = ") && strings.Contains(line, "https://") && !strings.Contains(line, "github") {
			url = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "url = "))
		}
	}
	if url == "" {
		t.Skip("the fixture names no server url")
	}
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, []byte(strings.Replace(string(src), url, `"http://172.16.0.9:7071"`, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	if code := run([]string{path}, &out, &errOut); code != 1 {
		t.Fatalf("without the option exit %d, want 1: %s", code, errOut.String())
	}
	out.Reset()
	errOut.Reset()
	if code := run([]string{"--allow-http", path}, &out, &errOut); code != 0 {
		t.Fatalf("with the option exit %d: %s", code, errOut.String())
	}
}
