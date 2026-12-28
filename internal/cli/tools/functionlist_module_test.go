package tools

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFunctionListWritesChecksAndHashesTheListOfA16BitProgram(t *testing.T) {
	root := t.TempDir()
	files := map[string]string{
		filepath.Join(".reddington", "modules.toml"): "[[module]]\nfile = 'GAME16.EXE'\ncompiler = 'msc-7.0'\nsources = 'src/game16/*.c'\n",
		filepath.Join("src", "game16", "B.c"):        "// 2:0010 MATCH flags=/AM size=4\nvoid B(void) {}\n",
		filepath.Join("src", "game16", "A.c"):        "// 1:0010 MATCH flags=/AM size=6\nvoid A(void) {}\n",
	}
	for name, text := range files {
		path := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(root, ".reddington", "functions_game16.toml")
	call := func(extra ...string) (int, string, string) {
		args := append([]string{"function-list", "--module", "GAME16.EXE", "--out", out}, extra...)
		var stdout, stderr bytes.Buffer
		t.Chdir(root)
		return run(args, &stdout, &stderr), stdout.String(), stderr.String()
	}
	if code, _, errText := call("--check"); code != 1 || !strings.Contains(errText, "is out of date") {
		t.Fatalf("no list yet: exit %d, stderr %q", code, errText)
	}
	if code, out, errText := call("--write"); code != 0 || out != "wrote functions_game16.toml: 2 functions\n" {
		t.Fatalf("write: exit %d, stdout %q, stderr %q", code, out, errText)
	}
	data, err := os.ReadFile(out) //nolint:gosec // G304: a file the test wrote
	if err != nil || !strings.HasPrefix(string(data), "# GAME16.EXE functions whose header says MATCH") ||
		!strings.Contains(string(data), "--compiler msc-7.0 and --symbols orig/GAME16.SYM.") ||
		strings.Index(string(data), `name = "A"`) > strings.Index(string(data), `name = "B"`) {
		t.Fatalf("list: %q, %v", data, err)
	}
	if code, text, _ := call("--check"); code != 0 || text != "functions_game16.toml is current (2 functions)\n" {
		t.Fatalf("check: exit %d, stdout %q", code, text)
	}
	if code, text, _ := call("--sha256"); code != 0 || len(strings.TrimSpace(text)) != 64 {
		t.Fatalf("sha256: exit %d, stdout %q", code, text)
	}
	// The flags override what the banner names.
	if code, _, _ := call("--write", "--compiler", "msc-8.0", "--symbols-file", "orig/X.SYM"); code != 0 {
		t.Fatalf("write with flags: exit %d", code)
	}
	if data, _ := os.ReadFile(out); !strings.Contains(string(data), "--compiler msc-8.0 and --symbols orig/X.SYM.") { //nolint:gosec // G304: a file the test wrote
		t.Fatalf("banner: %q", data)
	}
	if code, _, errText := call("--write", "--module", "NOPE.EXE"); code != 2 || !strings.Contains(errText, "no module NOPE.EXE") {
		t.Fatalf("unknown module: exit %d, stderr %q", code, errText)
	}
}
