package tools

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestReddingtonToolsNeedsAKnownSubcommand(t *testing.T) {
	for _, args := range [][]string{nil, {"nothing"}, {"public-check", "--staged", "--history"}, {"public-check", "extra"}} {
		var stdout, stderr bytes.Buffer
		if got := run(args, &stdout, &stderr); got != 2 || stderr.Len() == 0 {
			t.Errorf("%v: exit %d, stderr %q", args, got, stderr.String())
		}
	}
}

func TestPublicCheckChecksAFolder(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "ok.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if got := run([]string{"public-check", "--dir", dir}, &stdout, &stderr); got != 0 || !strings.Contains(stdout.String(), "checked 1 files, 0 findings") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, stdout.String(), stderr.String())
	}
}
