package kit

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reddington/internal/config"
	"reddington/internal/protocol"
)

type fakeLedger struct{ events []protocol.LedgerEvent }

func (f *fakeLedger) LedgerEvents(project string) []protocol.LedgerEvent {
	var out []protocol.LedgerEvent
	for _, ev := range f.events {
		if project == "" || ev.ProjectID == project {
			out = append(out, ev)
		}
	}
	return out
}

func (f *fakeLedger) match(project, hash, function string) {
	f.matchAt(project, hash, function, time.Now())
}

func (f *fakeLedger) matchAt(project, hash, function string, at time.Time) {
	f.events = append(f.events, protocol.LedgerEvent{Kind: "match", ProjectID: project, ConfigHash: hash, Detail: function + " rowkey", TSUnix: at.Unix()})
}

func (f *fakeLedger) verify(project, hash, function string) {
	f.events = append(f.events, protocol.LedgerEvent{Kind: "verified", ProjectID: project, ConfigHash: hash, Detail: function + " rowkey", TSUnix: time.Now().Unix()})
}

// progress is the page's progress line for these counts.
func progress(verified, bytes, claimed, open int) string {
	return fmt.Sprintf("Progress: %d functions verified (%d bytes), %d claimed and awaiting the trusted verifier, %d open", verified, bytes, claimed, open)
}

const twoFunctions = "[[function]]\nname = \"fn_a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3\"\n\n" +
	"[[function]]\nname = \"fn_b\"\nsource = \"src/b.cpp\"\naddress = \"0x00402000\"\nsize = 10\nflags = \"-3\"\n"

// writeProject writes a func-bytes config and its pinned function list into <dir>/.reddington and returns the config path
// and its hash.
func writeProject(t *testing.T, list string) (cfgPath, hash string) {
	t.Helper()
	return writeProjectWithOpen(t, list, "")
}

// writeProjectWithOpen is writeProject with a pinned open list too (none when open is empty).
func writeProjectWithOpen(t *testing.T, list, open string) (cfgPath, hash string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), ".reddington")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	listSum := sha256.Sum256([]byte(list))
	openLines := ""
	if open != "" {
		openSum := sha256.Sum256([]byte(open))
		if err := os.WriteFile(filepath.Join(dir, "open.toml"), []byte(open), 0o600); err != nil {
			t.Fatal(err)
		}
		openLines = fmt.Sprintf("open = %q\nopen_sha256 = %q\n", "open.toml", hex.EncodeToString(openSum[:]))
	}
	if err := os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	doc := fmt.Sprintf(`[project]
id = "kit-project"
repo = "https://github.com/example/kit-decomp"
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
%s`, strings.Repeat("1", 64), strings.Repeat("2", 64), hex.EncodeToString(listSum[:]), openLines)
	cfgPath = filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("the fixture config is invalid: %v", err)
	}
	hash, err = config.ConfigHash(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return cfgPath, hash
}

func TestSourceRefusesAConfigThatIsNotTheRegisteredOne(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	src := NewSource(&fakeLedger{})
	if err := src.Add("kit-project", cfgPath, strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("a wrong hash: %v", err)
	}
	if err := src.Add("kit-project", filepath.Join(t.TempDir(), "gone.toml"), hash); err == nil {
		t.Fatal("a missing config was accepted")
	}
	bad := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(bad, []byte("not = toml ["), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := src.Add("kit-project", bad, hash); err == nil {
		t.Fatal("an invalid config was accepted")
	}
	if _, _, ok := src.Page("kit-project"); ok {
		t.Fatal("a refused project is served")
	}
}

func TestSourceRefusesAListThatBreaksItsPin(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	listPath := filepath.Join(filepath.Dir(cfgPath), "functions.toml")
	if err := os.WriteFile(listPath, []byte(twoFunctions+"\n# edited\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewSource(&fakeLedger{}).Add("kit-project", cfgPath, hash); err == nil || !strings.Contains(err.Error(), "pinned SHA-256") {
		t.Fatalf("an edited list: %v", err)
	}
	if err := os.Remove(listPath); err != nil {
		t.Fatal(err)
	}
	if err := NewSource(&fakeLedger{}).Add("kit-project", cfgPath, hash); err == nil {
		t.Fatal("a missing list was accepted though the config names one")
	}
}

func TestSourceWithoutALedgerShowsNoWork(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions)
	src := NewSource(nil)
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	if page, _, ok := src.Page("kit-project"); !ok || !strings.Contains(page, progress(0, 0, 0, 2)) {
		t.Fatalf("page = %q, ok %v", page, ok)
	}
	src.SetLedger(&fakeLedger{events: []protocol.LedgerEvent{
		{Kind: "verified", ProjectID: "kit-project", ConfigHash: hash, Detail: "fn_b k", TSUnix: time.Now().Unix()},
	}})
	if page, _, _ := src.Page("kit-project"); !strings.Contains(page, progress(1, 10, 0, 1)) {
		t.Fatalf("page = %q", page)
	}
}

func TestAProjectWithoutAListCountsFunctionsButNotBytes(t *testing.T) {
	dir := t.TempDir()
	doc := `[project]
id = "rom-project"
repo = "https://github.com/example/rom-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[rom]
name = "game.rom"
sha256 = ["` + strings.Repeat("1", 64) + `"]

[server]
url = "https://coordinator.example.org"

[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_dir_sha256 = "` + strings.Repeat("2", 64) + `"

[assets]
manifest = "assets.json"

[build]
command = "make"
verify_command = "make verify"
match_gate = "rom-sha1"

[work]
generators = ["permute"]
shard_count = 4
salt = "0123456789abcdef"
`
	cfgPath := filepath.Join(dir, "config.toml")
	if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := config.ConfigHash(cfg)
	ledger := &fakeLedger{}
	ledger.verify("rom-project", hash, "fn_x")
	src := NewSource(ledger)
	if err := src.Add("rom-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	if page, _, _ := src.Page("rom-project"); !strings.Contains(page, progress(1, 0, 0, 0)) {
		t.Fatalf("page = %q", page)
	}
}

// romProject writes a ROM project's config (no function list) and returns its path and hash.
func romProject(t *testing.T) (cfgPath, hash string) {
	t.Helper()
	doc := `[project]
id = "rom-project"
repo = "https://github.com/example/rom-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[rom]
name = "game.rom"
sha256 = ["` + strings.Repeat("1", 64) + `"]

[server]
url = "https://coordinator.example.org"

[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_dir_sha256 = "` + strings.Repeat("2", 64) + `"

[assets]
manifest = "assets.json"

[build]
command = "make"
verify_command = "make verify"
match_gate = "rom-sha1"

[work]
generators = ["permute"]
shard_count = 4
salt = "0123456789abcdef"
`
	cfgPath = filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(cfgPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ = config.ConfigHash(cfg)
	return cfgPath, hash
}

func TestAProjectIsServedUnderTheIDInItsConfigAndOnlyThat(t *testing.T) {
	cfgPath, hash := writeProject(t, twoFunctions) // the config text says id = "kit-project"
	ledger := &fakeLedger{}
	ledger.verify("kit-project", hash, "fn_a")
	ledger.verify("another-project", hash, "fn_b") // another project's rows are not counted
	src := NewSource(ledger)
	if err := src.Add("another-project", cfgPath, hash); err == nil || !strings.Contains(err.Error(), `names project "kit-project"`) {
		t.Fatalf("a registration under another id: %v", err)
	}
	if err := src.Add("kit-project", cfgPath, hash); err != nil {
		t.Fatal(err)
	}
	page, _, ok := src.Page("kit-project")
	if !ok || !strings.Contains(page, progress(1, 6, 0, 1)) {
		t.Fatalf("page = %q, ok %v: want only the project's own ledger", page, ok)
	}
	if _, _, ok := src.Page("another-project"); ok {
		t.Error("the project is also served under another id")
	}
	if _, ok := src.Bands("kit-project"); !ok {
		t.Error("no bands under the project id")
	}
	if _, ok := src.Packet("kit-project", "fn_a"); !ok {
		t.Error("no packet under the project id")
	}
}
