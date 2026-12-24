// Package projecttest writes a complete project checkout for tests: a func-bytes config with a pinned function list and a
// pinned open list, and a public server URL.
package projecttest

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	functions = "[[function]]\nname = \"fn_a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3\"\n"
	open      = "[[function]]\nname = \"fn_b\"\nsource = \"src/b.cpp\"\naddress = \"0x00402000\"\ngap = 16\n"
)

func pin(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// Write lays a passing project out in a new temporary directory and returns the checkout's root. extra is TOML appended to
// the config, for example a [landing] table.
func Write(t testing.TB, extra string) string {
	t.Helper()
	root := t.TempDir()
	dir := filepath.Join(root, ".reddington")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`[project]
id = "test-project"
repo = "https://github.com/example/test-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[target]
kind = "pe-exe"
name = "WIDGET.EXE"
sha256 = [%q]

[server]
url = "https://coordinator.example.org"

[toolchain]
mode = "local"
compiler_id = "borland-cpp-4.5"
compiler_dir = ".reddington/tools/bcc45"
compiler_dir_sha256 = %q

[assets]
manifest = "assets.json"

[build]
command = "gate"
verify_command = "gate --function {function}"
match_gate = "func-bytes"

[work]
generators = ["flags"]
shard_count = 1
salt = "0123456789abcdef"
functions = "functions.toml"
functions_sha256 = %q
open = "open.toml"
open_sha256 = %q

%s
`, strings.Repeat("1", 64), strings.Repeat("2", 64), pin(functions), pin(open), extra)
	for name, text := range map[string]string{"config.toml": doc, "functions.toml": functions, "open.toml": open} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
