package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"reddington/internal/contributor"
	"reddington/internal/onboarding"
	"reddington/internal/platform"
	"reddington/internal/server"
	"reddington/internal/verify"
)

const cliAdminToken = "0123456789abcdef0123456789abcdef"

type keysFixture struct {
	configPath, treeDir, projectID string
	srv                            *server.Server
	url                            string
	client                         *http.Client
}

// newKeysFixture is a coordinator with one ROM project registered with the given require_contributor_keys flag.
func newKeysFixture(t *testing.T, require bool) *keysFixture {
	t.Helper()
	dir := t.TempDir()
	toolchain := filepath.Join(dir, "toolchain")
	if err := os.MkdirAll(toolchain, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolchain, "cc"), []byte("c"), 0o755); err != nil {
		t.Fatal(err)
	}
	treeDir := filepath.Join(dir, "tree")
	if err := os.MkdirAll(treeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(dir, "config.toml")
	document := fmt.Sprintf(`[project]
id = "keys-project"
repo = "https://github.com/example/keys-decomp"
base_commit = "0123456789abcdef0123456789abcdef01234567"
[rom]
name = "k.rom"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]
[server]
url = "https://coordinator.example.org"
[toolchain]
mode = "local"
compiler_dir = "tools/cc"
compiler_dir_sha256 = %q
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
`, verify.HashDir(toolchain))
	if err := os.WriteFile(configPath, []byte(document), 0o644); err != nil {
		t.Fatal(err)
	}
	decl, err := onboarding.LoadProject(configPath)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(nil)
	signer, _ := server.GenerateSigner()
	srv, err := server.New(server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 300,
		Projects: []server.ProjectConfig{{
			ProjectID: decl.Config.Project.ID, ConfigHash: decl.ConfigHash, HashVersion: decl.HashVersion, Repo: decl.Config.Project.Repo,
			BaseCommit: decl.Config.Project.BaseCommit, PublicKey: base64.StdEncoding.EncodeToString(pub), RequireContributorKeys: require,
		}},
	}, server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &keysFixture{configPath: configPath, treeDir: treeDir, projectID: decl.Config.Project.ID, srv: srv, url: ts.URL, client: ts.Client()}
}

func (f *keysFixture) approveNext(t *testing.T) {
	t.Helper()
	call := func(method, path string, body any) []byte {
		raw, _ := json.Marshal(body)
		req := httptest.NewRequest(method, path, bytes.NewReader(raw))
		req.RemoteAddr = "127.0.0.1:1"
		req.Header.Set("Authorization", "Bearer "+cliAdminToken)
		rec := httptest.NewRecorder()
		f.srv.AdminHandler(cliAdminToken).ServeHTTP(rec, req)
		return rec.Body.Bytes()
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		var list struct {
			Pending []server.PendingView `json:"pending"`
		}
		_ = json.Unmarshal(call(http.MethodGet, "/admin/connections", nil), &list)
		if len(list.Pending) > 0 {
			call(http.MethodPost, "/admin/approve", map[string]string{"code": list.Pending[0].Code, "fingerprint": list.Pending[0].Fingerprint})
			return
		}
	}
	t.Error("no connection request arrived")
}

func noEnv(string) string { return "" }

func TestConnectNeedsAServerAProjectAndALabel(t *testing.T) {
	for name, args := range map[string][]string{
		"nothing":      {},
		"no project":   {"--server", "https://c.example", "--label", "x"},
		"no label":     {"--server", "https://c.example", "--project", "p"},
		"a bad server": {"--server", "ftp://c.example", "--project", "p", "--label", "x"},
		"a long label": {"--server", "https://c.example", "--project", "p", "--label", strings.Repeat("x", 65)},
		"a non-ascii":  {"--server", "https://c.example", "--project", "p", "--label", "caf\u00e9"},
	} {
		var out, errw bytes.Buffer
		if code := runConnect(context.Background(), args, &out, &errw, platform.NewFakeKeyring(), noEnv); code != 2 {
			t.Errorf("%s: exit %d, want 2 (%s)", name, code, errw.String())
		}
	}
}

func TestConnectWithAKeyFileKeepsTheSeedOutOfEveryOutput(t *testing.T) {
	f := newKeysFixture(t, true)
	keyFile := filepath.Join(t.TempDir(), "contributor.key")
	var out, errw bytes.Buffer
	go f.approveNext(t)
	code := runConnect(context.Background(), []string{"--server", f.url, "--project", f.projectID, "--label", "build box",
		"--contributor-key-file", keyFile, "--poll-every", "5ms"}, &out, &errw, nil, noEnv)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out.String(), errw.String())
	}
	store := contributor.Store{KeyFile: keyFile, ServerURL: f.url}
	id, key, ok := store.Load(f.projectID)
	if !ok || !strings.Contains(out.String(), id) || !strings.Contains(out.String(), server.Fingerprint(key.Public().(ed25519.PublicKey))) {
		t.Fatalf("the output lacks the id or the fingerprint:\n%s", out.String())
	}
	seed := base64.StdEncoding.EncodeToString(key.Seed())
	if all := out.String() + errw.String(); strings.Contains(all, seed) || strings.Contains(all, seed[:12]) {
		t.Fatalf("the seed reached an output:\n%s", all)
	}
}

func TestConnectTakesTheKeyFileFromTheEnvironment(t *testing.T) {
	f := newKeysFixture(t, true)
	keyFile := filepath.Join(t.TempDir(), "from-env.key")
	env := func(k string) string {
		if k == "REDDINGTON_CONTRIBUTOR_KEY_FILE" {
			return keyFile
		}
		return ""
	}
	var out, errw bytes.Buffer
	go f.approveNext(t)
	if code := runConnect(context.Background(), []string{"--server", f.url, "--project", f.projectID, "--label", "x", "--poll-every", "5ms"}, &out, &errw, nil, env); code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if _, err := os.Stat(keyFile); err != nil {
		t.Fatalf("the key file named by the environment was not written: %v", err)
	}
}

func TestConnectRefusesAKeyFileInsideTheTree(t *testing.T) {
	f := newKeysFixture(t, true)
	var out, errw bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second) // a missing refusal waits for an operator: fail, do not hang
	defer cancel()
	code := runConnect(ctx, []string{"--server", f.url, "--project", f.projectID, "--label", "x", "--tree", f.treeDir,
		"--contributor-key-file", filepath.Join(f.treeDir, "contributor.key")}, &out, &errw, nil, noEnv)
	if code == 0 || !strings.Contains(errw.String(), "inside the tree") {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if _, err := os.Stat(filepath.Join(f.treeDir, "contributor.key")); err == nil {
		t.Fatal("a key file was written inside the tree")
	}
}

func TestConnectAgainAfterARevocationFailsClearly(t *testing.T) {
	f := newKeysFixture(t, true)
	keyFile := filepath.Join(t.TempDir(), "contributor.key")
	args := []string{"--server", f.url, "--project", f.projectID, "--label", "x", "--contributor-key-file", keyFile, "--poll-every", "5ms"}
	var out, errw bytes.Buffer
	go f.approveNext(t)
	if code := runConnect(context.Background(), args, &out, &errw, nil, noEnv); code != 0 {
		t.Fatalf("first connect: %s", errw.String())
	}
	id, _, _ := (contributor.Store{KeyFile: keyFile, ServerURL: f.url}).Identity(f.projectID)
	if err := f.srv.RevokeContributor(id); err != nil {
		t.Fatal(err)
	}
	out.Reset()
	errw.Reset()
	code := runConnect(context.Background(), args, &out, &errw, nil, noEnv)
	if code == 0 || !strings.Contains(errw.String(), "revoked") {
		t.Fatalf("exit %d, stderr %q: want a failure that says the contributor was revoked", code, errw.String())
	}
}

func TestPreflightPassesWhenKeysAreNotRequired(t *testing.T) {
	f := newKeysFixture(t, false)
	var out, errw bytes.Buffer
	if code := runPreflight(context.Background(), []string{"--config", f.configPath, "--server", f.url,
		"--contributor-key-file", filepath.Join(t.TempDir(), "none.key")}, &out, &errw, nil, noEnv, f.client); code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
}

func TestPreflightStopsWithCode64WhenKeysAreRequiredAndThereIsNoIdentity(t *testing.T) {
	f := newKeysFixture(t, true)
	var out, errw bytes.Buffer
	code := runPreflight(context.Background(), []string{"--config", f.configPath, "--server", f.url,
		"--contributor-key-file", filepath.Join(t.TempDir(), "none.key")}, &out, &errw, nil, noEnv, f.client)
	msg := errw.String()
	if code != 64 || !strings.Contains(msg, "reddington-worker connect") || !strings.Contains(msg, "reddington-server approve") {
		t.Fatalf("exit %d, stderr %q: want 64 and a message that names connect and approve", code, msg)
	}
}

func TestPreflightPassesOnceTheIdentityIsApproved(t *testing.T) {
	f := newKeysFixture(t, true)
	keyFile := filepath.Join(t.TempDir(), "contributor.key")
	var out, errw bytes.Buffer
	go f.approveNext(t)
	if code := runConnect(context.Background(), []string{"--server", f.url, "--project", f.projectID, "--label", "x",
		"--contributor-key-file", keyFile, "--poll-every", "5ms"}, &out, &errw, nil, noEnv); code != 0 {
		t.Fatalf("connect: %s", errw.String())
	}
	out.Reset()
	errw.Reset()
	if code := runPreflight(context.Background(), []string{"--config", f.configPath, "--server", f.url, "--contributor-key-file", keyFile},
		&out, &errw, nil, noEnv, f.client); code != exitKeyed {
		t.Fatalf("exit %d: %s, want %d (required and in place)", code, errw.String(), exitKeyed)
	}
}

func TestPreflightReportsAKeyFileOthersCanReadOnPOSIX(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows has no mode bits: the check is skipped there and covered by the store test")
	}
	f := newKeysFixture(t, true)
	keyFile := filepath.Join(t.TempDir(), "contributor.key")
	var out, errw bytes.Buffer
	go f.approveNext(t)
	runConnect(context.Background(), []string{"--server", f.url, "--project", f.projectID, "--label", "x", "--contributor-key-file", keyFile, "--poll-every", "5ms"}, &out, &errw, nil, noEnv)
	if err := os.Chmod(keyFile, 0o644); err != nil {
		t.Fatal(err)
	}
	errw.Reset()
	if code := runPreflight(context.Background(), []string{"--config", f.configPath, "--server", f.url, "--contributor-key-file", keyFile},
		&out, &errw, nil, noEnv, f.client); code != 64 || !strings.Contains(errw.String(), "chmod 600") {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
}
