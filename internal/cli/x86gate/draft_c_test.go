package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Borland compiles C and C++ differently, so its drafts are written in both; Visual C++ drafts stay C++ only.
func TestDraftWritesCFormsForBorland(t *testing.T) {
	dir, _ := seedsFixture(t)
	t.Chdir(dir)
	for compiler, want := range map[string]bool{"borland-4.02": true, "msvc-6.0": false} {
		out := "drafts-" + compiler
		var stdout, stderr bytes.Buffer
		args := []string{"draft", "--target", "T.EXE", "--table", "functions.csv", "--functions", "functions.toml",
			"--flags", "-3", "--compiler", compiler, "--out", out}
		if c := run(args, &stdout, &stderr, copyStub{}); c != 0 {
			t.Fatalf("exit %d: %s", c, stderr.String())
		}
		found, err := filepath.Glob(out + "/src/*.c")
		if err != nil || (len(found) > 0) != want {
			t.Fatalf("%s: C drafts %v (%v)", compiler, found, err)
		}
		for _, f := range found {
			text, err := os.ReadFile(f)
			if err != nil || strings.Contains(string(text), `extern "C"`) || strings.Contains(string(text), "::") || strings.Contains(string(text), "(bool)") {
				t.Errorf("%s is not C (%v):\n%s", f, err, text)
			}
		}
	}
}
