package e2e

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/attribution"
	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/onboarding"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/trusted"
	"reddington/internal/verify"
	"reddington/internal/worker"
)

// loopFixture is a fully config-driven project plus the local material a
// contributor worker needs. No ROM, compiler or real credential is involved:
// digests are shaped correctly, the verification runner is injected, and the
// submission key is generated in memory for this test only.
type loopFixture struct {
	t            *testing.T
	h            *harness
	cfgPath      string
	treeDir      string
	toolchainDir string
	decl         *onboarding.Project
	projectID    string
	configHash   string
	seed         string
	pub          ed25519.PublicKey
	priv         ed25519.PrivateKey
	identity     attribution.Identity
}

func newLoopFixture(t *testing.T, h *harness) *loopFixture {
	t.Helper()
	return newLoopFixtureWithGenerators(t, h, []string{"permute"})
}

func newLoopFixtureWithGenerators(t *testing.T, h *harness, generators []string) *loopFixture {
	t.Helper()
	dir := t.TempDir()

	toolchainDir := filepath.Join(dir, "toolchain")
	if err := os.MkdirAll(toolchainDir, 0o755); err != nil {
		t.Fatalf("mkdir toolchain: %v", err)
	}
	if err := os.WriteFile(filepath.Join(toolchainDir, "cc"), []byte("test compiler\n"), 0o755); err != nil {
		t.Fatalf("write toolchain: %v", err)
	}
	toolchainHash := verify.HashDir(toolchainDir)
	if toolchainHash == "" {
		t.Fatal("toolchain hash is empty")
	}

	treeDir := filepath.Join(dir, "tree")
	if err := os.MkdirAll(filepath.Join(treeDir, "src"), 0o755); err != nil {
		t.Fatalf("mkdir tree: %v", err)
	}
	source := "int a = 1;\n" +
		"int b = 2;\n" +
		"int x = a + b;\n" +
		"int y = a * b;\n" +
		"int z = x;\n" +
		"z = z + y;\n" +
		"int bigger(int a, int b) {\n" +
		"  if (a < b) {\n" +
		"    a++;\n" +
		"  }\n" +
		"  return a + b;\n" +
		"}\n"
	if err := os.WriteFile(filepath.Join(treeDir, "src", "main.c"), []byte(source), 0o644); err != nil {
		t.Fatalf("write source: %v", err)
	}
	if err := os.WriteFile(filepath.Join(treeDir, "README.md"), []byte("local checkout\n"), 0o644); err != nil {
		t.Fatalf("write readme: %v", err)
	}

	cfgPath := filepath.Join(dir, "config.toml")
	generatorList := "[" + strings.Join(quoted(generators), ", ") + "]"
	document := fmt.Sprintf(`[project]
id = "loop-project"
repo = "https://github.com/example/loop-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[rom]
name = "loop.rom"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]

[server]
url = "https://coordinator.example.org"

[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_id = "ido5.3-recomp"
compiler_dir_sha256 = %q

[assets]
manifest = "assets.json"

[build]
command = "make -j4"
verify_command = "make verify"
match_gate = "rom-sha1"

[work]
generators = %s
shard_count = 4
salt = "0123456789abcdef"
`, toolchainHash, generatorList)
	if err := os.WriteFile(cfgPath, []byte(document), 0o644); err != nil {
		t.Fatalf("write config: %v", err)
	}

	decl, err := onboarding.LoadProject(cfgPath)
	if err != nil {
		t.Fatalf("LoadProject: %v", err)
	}
	if len(decl.Config.Work.Generators) != len(generators) {
		t.Fatalf("fixture generators = %v, want %v", decl.Config.Work.Generators, generators)
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if err := h.srv.Register(decl.Config.Project.ID, decl.ConfigHash,
		decl.Config.Project.Repo, decl.Config.Project.BaseCommit, pub); err != nil {
		t.Fatalf("Register: %v", err)
	}
	return &loopFixture{
		t: t, h: h, cfgPath: cfgPath, treeDir: treeDir, toolchainDir: toolchainDir,
		decl: decl, projectID: decl.Config.Project.ID, configHash: decl.ConfigHash,
		pub: pub, priv: priv, seed: base64.StdEncoding.EncodeToString(priv.Seed()),
		identity: attribution.Identity{Name: "Ada Lovelace", Email: "ada@example.org", Login: "ada"},
	}
}

// workerOptions points the worker at the real httptest server router and hands
// it the in-memory submission key. No key file, flag string or environment
// variable is persisted anywhere.
func (f *loopFixture) workerOptions(gate worker.SubmissionGate) worker.Options {
	return f.workerOptionsFor("permute", gate)
}

func (f *loopFixture) workerOptionsFor(generator string, gate worker.SubmissionGate) worker.Options {
	f.t.Helper()
	return worker.Options{
		ConfigPath:    f.cfgPath,
		TreeDir:       f.treeDir,
		ServerURL:     f.h.httpServer.URL,
		ContributorID: "ada",
		Generator:     generator,
		Client:        f.h.httpServer.Client(),
		Keys:          worker.ExplicitKey{Seed: f.seed},
		Gate:          gate,
	}
}

// quoted renders a TOML string array for the fixture config.
func quoted(values []string) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = `"` + v + `"`
	}
	return out
}

func (f *loopFixture) submission(res worker.Result, row protocol.ResultRow) trusted.Submission {
	f.t.Helper()
	candidate, ok := res.Candidates[row.Key]
	if !ok {
		f.t.Fatalf("no local candidate for row %s", row.Key)
	}
	return trusted.Submission{
		ProjectID:     res.ProjectID,
		ConfigHash:    res.ConfigHash,
		JobKey:        res.Lease.JobKey,
		ContributorID: res.ContributorID,
		Row:           row,
		Candidate:     candidate,
		Identity:      f.identity,
		CreateOptions: prbot.CreateOptions{
			Repo: "example/repo", Base: "master", Head: "reddington/loop", Title: "Reddington: verified match",
		},
	}
}

// columnSink records accepted result rows for the trusted-side submission
// step; a rejected gate must leave it empty.
type columnSink struct {
	rows []protocol.ResultRow
}

func (s *columnSink) Submit(row protocol.ResultRow) error {
	s.rows = append(s.rows, row)
	return nil
}

// verifierGate is an authoritative pre-submission gate. It never grants
// credit: the server and the trusted node still re-verify independently.
type verifierGate struct {
	v            *verify.Verifier
	cfg          *config.Config
	configHash   string
	jobKey       string
	baseDir      string
	toolchainDir string
}

func (g *verifierGate) Allow(row protocol.ResultRow, candidate engine.Candidate) bool {
	in := verify.Input{
		ProjectID:        g.cfg.Project.ID,
		ConfigHash:       g.configHash,
		JobKey:           g.jobKey,
		RowKey:           row.Key,
		BaseDir:          g.baseDir,
		Patch:            candidate.Files,
		VerifyCommand:    g.cfg.Build.VerifyCommand,
		ToolchainDir:     g.toolchainDir,
		ToolchainSHA256:  g.cfg.Toolchain.CompilerDirSHA256,
		ContributorMatch: row.Outcome == "match",
	}
	verdict, err := g.v.Verify(in)
	return err == nil && verdict.Accepted
}

func (f *loopFixture) gate(runner verify.Runner, jobKey string) worker.SubmissionGate {
	f.t.Helper()
	return &verifierGate{
		v: verify.New(runner, nil), cfg: f.decl.Config, configHash: f.configHash,
		jobKey: jobKey, baseDir: f.treeDir, toolchainDir: f.toolchainDir,
	}
}
