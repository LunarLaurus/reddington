package trusted

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/attribution"
	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/platform"
	"reddington/internal/prbot"
	"reddington/internal/protocol"
	"reddington/internal/verify"
)

type countingRunner struct{ calls int }

func (r *countingRunner) Run(dir, command string, env []string) (string, string, error) {
	r.calls++
	return "ok", "", nil
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	c, err := config.Parse([]byte(`[project]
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
compiler_dir_sha256 = "2222222222222222222222222222222222222222222222222222222222222222"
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
`))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestDryRunIsTheDefaultCreator(t *testing.T) {
	p := New(verify.New(&countingRunner{}, nil))
	if _, ok := p.Creator().(prbot.DryRunCreator); !ok {
		t.Fatalf("default creator = %T, want prbot.DryRunCreator", p.Creator())
	}
}

func TestRealPRRequiresExplicitKeyringToken(t *testing.T) {
	ring := platform.NewFakeKeyring()
	if _, err := RealPRCreatorFromKeyring(ring, "reddington", "pr-token", "https://api.example.org"); err == nil {
		t.Fatal("real PR creator built without a keyring token")
	}
	if err := ring.Set("reddington", "pr-token", "test-token"); err != nil {
		t.Fatal(err)
	}
	creator, err := RealPRCreatorFromKeyring(ring, "reddington", "pr-token", "https://api.example.org")
	if err != nil {
		t.Fatalf("RealPRCreatorFromKeyring: %v", err)
	}
	if _, ok := creator.(*prbot.HTTPCreator); !ok {
		t.Fatalf("creator = %T, want *prbot.HTTPCreator", creator)
	}
}

func TestUnclaimedRowIsRefusedBeforeTheGate(t *testing.T) {
	runner := &countingRunner{}
	cfg := testConfig(t)
	baseDir := t.TempDir()
	toolchainDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(toolchainDir, "cc"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Toolchain.CompilerDirSHA256 = verify.HashDir(toolchainDir)
	p := New(verify.New(runner, nil))
	sub := Submission{
		ProjectID: "loop-project", ConfigHash: strings64("a"), JobKey: "job",
		Row:       protocol.ResultRow{Key: "row", Outcome: "scored"},
		Candidate: engine.Candidate{Files: map[string][]byte{"a.c": []byte("int a;\n")}},
		Identity:  attribution.Identity{Name: "Ada", Email: "ada@example.org"},
	}
	if _, err := p.Process(context.Background(), cfg, baseDir, toolchainDir, sub); err == nil {
		t.Fatal("unclaimed row was accepted")
	}
	if runner.calls != 0 {
		t.Fatalf("gate called %d times for an unclaimed row", runner.calls)
	}
}

func TestFailingGateDoesNotPublishOrSubmit(t *testing.T) {
	cfg := testConfig(t)
	baseDir := t.TempDir()
	toolchainDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(baseDir, "a.c"), []byte("int a;\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolchainDir, "cc"), []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	cfg.Toolchain.CompilerDirSHA256 = verify.HashDir(toolchainDir)
	failing := &failingRunner{}
	creator := &recordCreator{}
	sink := &recordSink{}
	p := New(verify.New(failing, nil), WithCreator(creator), WithSink(sink))
	sub := Submission{
		ProjectID: "loop-project", ConfigHash: strings64("a"), JobKey: "job",
		Row:           protocol.ResultRow{Key: "row", Outcome: "match"},
		Candidate:     engine.Candidate{Files: map[string][]byte{"a.c": []byte("int b;\n")}},
		Identity:      attribution.Identity{Name: "Ada", Email: "ada@example.org"},
		CreateOptions: prbot.CreateOptions{Repo: "example/repo", Base: "master", Head: "h", Title: "t"},
	}
	out, err := p.Process(context.Background(), cfg, baseDir, toolchainDir, sub)
	if !errors.Is(err, ErrNotVerified) {
		t.Fatalf("error = %v, want ErrNotVerified", err)
	}
	if out.PR.URL != "" || out.AcceptedRows != 0 || creator.calls != 0 || len(sink.rows) != 0 {
		t.Fatalf("failed gate published or submitted: %+v", out)
	}
	if failing.calls != 1 {
		t.Fatalf("gate calls = %d, want one", failing.calls)
	}
}

type failingRunner struct{ calls int }

func (r *failingRunner) Run(dir, command string, env []string) (string, string, error) {
	r.calls++
	return "", "gate failed", errors.New("exit status 2")
}

type recordCreator struct {
	calls int
	body  string
}

func (c *recordCreator) Create(ctx context.Context, opts prbot.CreateOptions) (prbot.CreateResult, error) {
	c.calls++
	c.body = opts.Body
	return prbot.DryRunCreator{}.Create(ctx, opts)
}

type recordSink struct{ rows []protocol.ResultRow }

func (s *recordSink) Submit(row protocol.ResultRow) error {
	s.rows = append(s.rows, row)
	return nil
}

func strings64(seed string) string {
	const hex = "0123456789abcdef"
	out := ""
	for i := 0; i < 64; i++ {
		out += string(hex[(i+len(seed))%16])
	}
	return out
}
