package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/mcp"
	"reddington/internal/protocol"
	"reddington/internal/worker"
)

func TestBackendOptionsDecodePinnedKey(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := backendOptions{
		ServerURL: "https://coordinator.example",
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Identity:  "ada@example.com",
	}
	b, err := opts.backend()
	if err != nil {
		t.Fatal(err)
	}
	if len(b.ServerKey) != ed25519.PublicKeySize {
		t.Fatalf("key length = %d", len(b.ServerKey))
	}
	if b.Identity != "ada@example.com" {
		t.Fatalf("identity = %q", b.Identity)
	}
}

func TestBackendOptionsRejectBadKeyAndURL(t *testing.T) {
	base := backendOptions{ServerURL: "https://coordinator.example", Identity: "ada"}
	if _, err := base.backend(); err == nil {
		t.Fatal("missing key accepted")
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	badURL := backendOptions{ServerURL: "file:///etc/passwd", PublicKey: base64.StdEncoding.EncodeToString(pub), Identity: "ada"}
	if _, err := badURL.backend(); err == nil {
		t.Fatal("non-http URL accepted")
	}
}

func TestRunProcessesJSONLines(t *testing.T) {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	opts := backendOptions{
		ServerURL: "https://coordinator.example",
		PublicKey: base64.StdEncoding.EncodeToString(pub),
		Identity:  "ada",
	}
	b, err := opts.backend()
	if err != nil {
		t.Fatal(err)
	}
	var in = strings.NewReader("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
	var out bytes.Buffer
	if err := Run(in, &out, mcp.New(b, 4096)); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "list_projects") {
		t.Fatalf("unexpected output: %s", out.String())
	}
}

func TestSubmissionIsOffUnlessTheBridgeIsStartedWithIt(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	opts := backendOptions{ServerURL: "https://coordinator.example", PublicKey: base64.StdEncoding.EncodeToString(pub), Identity: "ada"}
	b, err := opts.backend()
	if err != nil || b.Keys != nil {
		t.Fatalf("default: keys %v, err %v", b.Keys, err)
	}
	opts.Submit = true
	if _, err := opts.backend(); err == nil || !strings.Contains(err.Error(), "--submit") {
		t.Fatalf("--submit without the options it scores with: %v", err)
	}
}

const funcBytesConfig = `[project]
id = "ww"
repo = "https://github.com/example/ww"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[target]
kind = "pe-exe"
name = "WIDGET.EXE"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]

[server]
url = "https://coordinator.example.org"

[toolchain]
mode = "local"
compiler_id = "borland-cpp-4.5"
compiler_dir = ".reddington/tools/bcc45"
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"

[assets]
manifest = "assets.json"

[build]
command = "gate"
verify_command = "gate --function {function} --target {target} --compiler-dir {compiler_dir} --functions {functions}"
match_gate = "func-bytes"

[work]
generators = ["author"]
shard_count = 1
salt = "0123456789abcdef"
functions = "functions.toml"
`

// The lists submitOptions writes outside the checkout, as a bridge's host stages them.
const (
	functionsText = "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3\"\n"
	symbolsText   = "[[symbol]]\nname = \"_g\"\naddress = \"0x00401000\"\n"
)

func digestOf(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// served is the run data of a manifest the bridge verified: the digests of the two lists, which the scorer checks the files
// against and passes to the gate.
var served = protocol.RunData{BaseCommit: strings.Repeat("c", 40), Functions: digestOf(functionsText), Symbols: digestOf(symbolsText)}

func submitOptions(t *testing.T) backendOptions {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cfgPath := dir + "/config.toml"
	if err := os.WriteFile(cfgPath, []byte(funcBytesConfig), 0o600); err != nil {
		t.Fatal(err)
	}
	lists := t.TempDir()
	for name, text := range map[string]string{"functions.toml": functionsText, "symbols.toml": symbolsText} {
		if err := os.WriteFile(filepath.Join(lists, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return backendOptions{
		ServerURL: "https://coordinator.example", PublicKey: base64.StdEncoding.EncodeToString(pub), Identity: "ada", Submit: true,
		ConfigPath: cfgPath, TreeDir: dir, Target: "/data/WIDGET.EXE", CompilerDir: "/data/bcc",
		FunctionsFile: filepath.Join(lists, "functions.toml"),
	}
}

func TestSubmitScoresWithTheProjectsOwnPinnedGateCommand(t *testing.T) {
	o := submitOptions(t)
	b, err := o.backend()
	if err != nil || b.Scoring == nil || b.Keys == nil {
		t.Fatalf("scoring %v, keys %v, err %v", b.Scoring, b.Keys, err)
	}
	scorer, err := b.Scoring.Scorer("ww", "ww_0044081d", served)
	if err != nil {
		t.Fatal(err)
	}
	fb, ok := scorer.(worker.FuncBytesScorer)
	if !ok || fb.Command == "" || !strings.Contains(fb.Command, "--function {function}") || fb.Values["function"] != "ww_0044081d" ||
		fb.Values["target"] != "/data/WIDGET.EXE" || fb.Values["functions"] != o.FunctionsFile || fb.Values["compiler_dir"] != "/data/bcc" ||
		fb.Values["functions_sha256"] != served.Functions {
		t.Fatalf("scorer = %#v", scorer)
	}
	// The project's command takes no digest, so the bridge checks the list itself: after a landing its checkout's list is
	// not the served one, and nothing is scored with it.
	stale := served
	stale.Functions = strings.Repeat("0", 64)
	if _, err := b.Scoring.Scorer("ww", "ww_0044081d", stale); err == nil || !strings.Contains(err.Error(), "the coordinator serves") {
		t.Fatalf("a list that is not the served one: %v", err)
	}
}

func TestSubmitNeedsEverythingItScoresWith(t *testing.T) {
	for _, drop := range []string{"ConfigPath", "TreeDir", "Target", "CompilerDir", "FunctionsFile"} {
		o := submitOptions(t)
		switch drop {
		case "ConfigPath":
			o.ConfigPath = ""
		case "TreeDir":
			o.TreeDir = ""
		case "Target":
			o.Target = ""
		case "CompilerDir":
			o.CompilerDir = ""
		case "FunctionsFile":
			o.FunctionsFile = ""
		}
		if _, err := o.backend(); err == nil || !strings.Contains(err.Error(), "--submit") {
			t.Errorf("without %s: %v", drop, err)
		}
	}
	o := submitOptions(t)
	o.ConfigPath = o.TreeDir + "/gone.toml"
	if _, err := o.backend(); err == nil {
		t.Error("a missing config was accepted")
	}
	// Without --submit none of this is needed.
	o = submitOptions(t)
	o.Submit, o.ConfigPath = false, ""
	if b, err := o.backend(); err != nil || b.Scoring != nil || b.Keys != nil {
		t.Fatalf("no submit: %v, %v", b, err)
	}
}

func TestSubmitScoresWithTheSymbolMapWhenTheConfigNamesOne(t *testing.T) {
	o := submitOptions(t)
	doc := strings.Replace(funcBytesConfig, "functions = \"functions.toml\"",
		"symbols = \"symbols.toml\"\nfunctions = \"functions.toml\"", 1)
	if err := os.WriteFile(o.ConfigPath, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	b, err := o.backend()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := b.Scoring.Scorer("ww", "ww_1", served); err == nil {
		t.Fatal("a config that names a symbol map was scored without the file")
	}
	o.SymbolsFile = filepath.Join(filepath.Dir(o.FunctionsFile), "symbols.toml")
	b, err = o.backend()
	if err != nil {
		t.Fatal(err)
	}
	scorer, err := b.Scoring.Scorer("ww", "ww_1", served)
	fb, ok := scorer.(worker.FuncBytesScorer)
	if err != nil || !ok || fb.Values["symbols"] != o.SymbolsFile || fb.Values["symbols_sha256"] != served.Symbols {
		t.Fatalf("scorer = %#v, err %v", scorer, err)
	}
}
