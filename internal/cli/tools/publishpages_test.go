package tools

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPublishPagesRefusesAStrayFileAndAMissingSite(t *testing.T) {
	site := t.TempDir()
	if err := os.WriteFile(filepath.Join(site, "stray.iso"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if got := run([]string{"publish-pages", "--site", site, "--remote", "unused"}, &stdout, &stderr); got != 3 ||
		!strings.Contains(stderr.String(), "stray.iso (a .iso file must never be published)") {
		t.Fatalf("exit %d, stderr %q", got, stderr.String())
	}
	stderr.Reset()
	if got := run([]string{"publish-pages", "--site", filepath.Join(site, "none"), "--remote", "unused"}, &stdout, &stderr); got != 3 ||
		!strings.Contains(stderr.String(), "does not exist") {
		t.Fatalf("exit %d, stderr %q", got, stderr.String())
	}
	stderr.Reset()
	if got := run([]string{"publish-pages", "extra"}, &stdout, &stderr); got != 2 {
		t.Fatalf("bad arguments: exit %d", got)
	}
}
