package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/onboarding"
	"reddington/internal/server"
	"reddington/internal/verify"
	"reddington/internal/worker"
)

const (
	fbFunction = "ww_00401000"
	fbSource   = "src/ww_00401000.cpp"
)

// fbSourceText is the base source, with a header in the real shape (flags=, size=, then a refs: line). The stub compiler
// matches only the candidate that puts "int b" before "int a".
const fbSourceText = "// 0x00401000 OPEN flags=-3 size=6\n" +
	"// refs: call 0x0043f799\n" +
	"extern void fn_0043f799();\n" +
	"void fn_00401000() {\n" +
	"  int a = 1;\n" +
	"  int b = 2;\n" +
	"  if (a < b) {\n" +
	"    fn_0043f799();\n" +
	"  }\n" +
	"}\n"

// funcBytesFixture is a func-bytes project: a synthetic PE target, a stub compiler, the real reddington-x86gate binary
// and a function list, all in a temporary directory. The target, the list and the compiler lie outside the scratch tree.
type funcBytesFixture struct {
	t                                                  *testing.T
	h                                                  *harness
	dir, treeDir, compilerDir, target, functions, gate string
	// open is the open list beside the config, when the fixture has one.
	open                     string
	cfgPath, seed, projectID string
	// functionsSHA256 and openSHA256 are the digests of the two lists, which the coordinator serves in the manifest.
	functionsSHA256, openSHA256 string
	// verifierKey is the key of the project\'s trusted verifier, registered with the server.
	verifierKey ed25519.PrivateKey
	decl        *onboarding.Project
}

// buildTool compiles one of this module's main packages into dir and returns the path of the program.
func buildTool(t *testing.T, dir, pkg, name string) string {
	t.Helper()
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", out, pkg)
	cmd.Dir = repoRoot(t)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go build %s: %v\n%s", pkg, err, output)
	}
	return out
}

// newFuncBytesFixture builds the project. verifyCommand is the pinned verify command, written with forward slashes; the
// placeholder {gate} stands for the path of the built gate binary.
func newFuncBytesFixture(t *testing.T, h *harness, generators []string, verifyCommand string) *funcBytesFixture {
	return newFuncBytesFixtureWith(t, h, generators, verifyCommand, false)
}

// newFuncBytesFixtureWith is newFuncBytesFixture with the project's require_contributor_keys flag set as asked.
func newFuncBytesFixtureWith(t *testing.T, h *harness, generators []string, verifyCommand string, requireKeys bool) *funcBytesFixture {
	return buildFuncBytesFixture(t, h, generators, verifyCommand, requireKeys, "", nil)
}

// newFuncBytesFixtureSets is newFuncBytesFixture whose matched list also holds one function per switch set in sets, so the
// project's own list yields those sets (with the fixture function's "-3 -O1") for the flags generator to try.
func newFuncBytesFixtureSets(t *testing.T, h *harness, generators []string, verifyCommand string, sets []string) *funcBytesFixture {
	return buildFuncBytesFixture(t, h, generators, verifyCommand, false, "", sets)
}

// borlandFiveMoreSets are the five sets that, with the fixture function's "-3 -O1", make the six a Borland project of the
// kind the flags tests assume has matched.
var borlandFiveMoreSets = []string{"-3", "-3 -r-", "-3 -O1 -r-", "-3 -O2", "-3 -O2 -r-"}

// newFuncBytesFixtureOpen is newFuncBytesFixture with an open list beside the config (work.open), so a worker can run with
// --open on the open function it names. The fixture's function list stays the project's matched list (work.functions).
func newFuncBytesFixtureOpen(t *testing.T, h *harness, generators []string, verifyCommand, openList string) *funcBytesFixture {
	return buildFuncBytesFixture(t, h, generators, verifyCommand, false, openList, nil)
}

// buildFuncBytesFixture builds the project; openList, when not empty, is the text of its open list, and each of extraSets
// adds a matched function that uses that switch set.
func buildFuncBytesFixture(t *testing.T, h *harness, generators []string, verifyCommand string, requireKeys bool,
	openList string, extraSets []string) *funcBytesFixture {
	t.Helper()
	dir := t.TempDir()
	f := &funcBytesFixture{t: t, h: h, dir: dir, projectID: "funcbytes-project"}
	bin := filepath.Join(dir, "bin")
	if err := os.MkdirAll(bin, 0o750); err != nil {
		t.Fatal(err)
	}
	f.gate = filepath.ToSlash(buildTool(t, bin, "./cmd/reddington-x86gate", "reddington-x86gate"))

	// The compiler directory: BIN/BCC32.EXE is the stub compiler.
	f.compilerDir = filepath.Join(dir, "compiler")
	if err := os.MkdirAll(filepath.Join(f.compilerDir, "BIN"), 0o750); err != nil {
		t.Fatal(err)
	}
	stub := buildTool(t, bin, "./internal/e2e/testdata/stubcc", "stubcc")
	raw, err := os.ReadFile(stub)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"BCC32.EXE", "CPP32.EXE"} {
		if err := os.WriteFile(filepath.Join(f.compilerDir, "BIN", name), raw, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	toolchainHash := verify.HashDir(f.compilerDir)

	// The target: one section holding the original function, a call to 0x0043f799 at 0x00401000.
	original := []byte{0xe8, 0, 0, 0, 0, 0xc3}
	rel := uint32(0x0043f799 - (0x00401000 + 1 + 4))
	original[1], original[2], original[3], original[4] = byte(rel), byte(rel>>8), byte(rel>>16), byte(rel>>24)
	image := x86fixture.PE(0x400000, original)
	f.target = filepath.Join(dir, "WIDGET.EXE")
	if err := os.WriteFile(f.target, image, 0o600); err != nil {
		t.Fatal(err)
	}
	targetSum := sha256.Sum256(image)

	// The function list, outside the tree.
	list := fmt.Sprintf("[[function]]\nname = %q\nsource = %q\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3 -O1\"\n", fbFunction, fbSource)
	for i, set := range extraSets {
		list += fmt.Sprintf("\n[[function]]\nname = %q\nsource = %q\naddress = \"0x%08x\"\nsize = 6\nflags = %q\n",
			fmt.Sprintf("ww_extra_%d", i), fmt.Sprintf("src/ww_extra_%d.cpp", i), 0x00402000+0x10*i, set)
	}
	f.functions = filepath.Join(dir, "project", "functions.toml") // beside the config, as .reddington/ holds both
	if err := os.MkdirAll(filepath.Dir(f.functions), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(f.functions, []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	// The coordinator serves the digests of the lists in its signed manifest; the config pins none.
	listSum := sha256.Sum256([]byte(list))
	f.functionsSHA256 = hex.EncodeToString(listSum[:])
	openLines := ""
	if openList != "" {
		f.open = filepath.Join(dir, "project", "open.toml")
		if err := os.WriteFile(f.open, []byte(openList), 0o600); err != nil {
			t.Fatal(err)
		}
		openSum := sha256.Sum256([]byte(openList))
		f.openSHA256 = hex.EncodeToString(openSum[:])
		openLines = "open = \"open.toml\"\n"
	}

	// The contributor's checkout.
	f.treeDir = filepath.Join(dir, "tree")
	if err := os.MkdirAll(filepath.Join(f.treeDir, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.treeDir, filepath.FromSlash(fbSource)), []byte(fbSourceText), 0o600); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(dir, "project", "config.toml")
	document := fmt.Sprintf(`[project]
id = %q
repo = "https://github.com/example/funcbytes-decomp"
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
command = %q
verify_command = %q
match_gate = "func-bytes"

[work]
generators = [%s]
shard_count = 64
salt = "0123456789abcdef"
functions = "functions.toml"
%s`, f.projectID, hex.EncodeToString(targetSum[:]), toolchainHash,
		strings.ReplaceAll(verifyCommand, "{gate}", f.gate), strings.ReplaceAll(verifyCommand, "{gate}", f.gate),
		strings.Join(quoted(generators), ", "), openLines)
	if err := os.WriteFile(cfgPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}
	f.cfgPath = cfgPath
	decl, err := onboarding.LoadProject(cfgPath)
	if err != nil {
		t.Fatalf("LoadProject: %v", err)
	}
	f.decl = decl
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	verifierPub, verifierPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.verifierKey = verifierPriv
	if err := h.srv.RegisterFull(server.Registration{
		ProjectID: decl.Config.Project.ID, ConfigHash: decl.ConfigHash, HashVersion: decl.HashVersion, Repo: decl.Config.Project.Repo, BaseCommit: decl.Config.Project.BaseCommit,
		PublicKey: pub, VerifierKey: verifierPub, ShardCount: server.DefaultShardCount, GeneratorVersions: map[string]string{},
		RequireContributorKeys: requireKeys, FunctionsSHA256: f.functionsSHA256, OpenSHA256: f.openSHA256,
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}
	f.seed = base64.StdEncoding.EncodeToString(priv.Seed())
	return f
}

// options is what a contributor passes to the worker for this function.
func (f *funcBytesFixture) options(generator string) worker.Options {
	return worker.Options{
		ConfigPath: f.cfgPath, TreeDir: f.treeDir, ServerURL: f.h.httpServer.URL, ContributorID: "ada", Generator: generator,
		Client: f.h.httpServer.Client(), Keys: worker.ExplicitKey{Seed: f.seed},
		Function: fbFunction, Target: f.target, CompilerDir: f.compilerDir, FunctionsFile: f.functions,
	}
}
