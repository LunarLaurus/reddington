package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"reddington/internal/onboarding"
	"reddington/internal/server"
	"reddington/internal/worker"
)

// manifestFixture is the CLI fixture's project registered with list digests, and the key the coordinator signs with.
type manifestFixture struct {
	configPath, serverURL string
	client                *http.Client
	signer                server.Signer
	functions, open       string
}

func newManifestFixture(t *testing.T) *manifestFixture {
	t.Helper()
	configPath, _, _, projectID, _, _, _ := newCLIFixture(t)
	decl, err := onboarding.LoadProject(configPath)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := server.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 300},
		server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f := &manifestFixture{configPath: configPath, signer: signer, functions: strings.Repeat("e", 64), open: strings.Repeat("f", 64)}
	if err := srv.RegisterFull(server.Registration{
		ProjectID: projectID, ConfigHash: decl.ConfigHash, HashVersion: decl.HashVersion, Repo: decl.Config.Project.Repo,
		BaseCommit: decl.Config.Project.BaseCommit, PublicKey: pub, FunctionsSHA256: f.functions, OpenSHA256: f.open,
	}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	f.serverURL, f.client = ts.URL, ts.Client()
	return f
}

func (f *manifestFixture) run(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := runManifest(context.Background(), args, &out, &errw, noEnv, f.client)
	return code, out.String(), errw.String()
}

// The manifest subcommand prints the verified run data, one "key value" line each, for the shell of the worker container.
func TestManifestPrintsTheBaseAndTheServedDigests(t *testing.T) {
	f := newManifestFixture(t)
	code, out, errText := f.run(t, "--config", f.configPath, "--server", f.serverURL)
	want := "base_commit 0123456789abcdef0123456789abcdef01234567\nfunctions_sha256 " + f.functions + "\nopen_sha256 " + f.open + "\n"
	if code != 0 || out != want {
		t.Fatalf("code %d, stdout %q, stderr %q; want %q", code, out, errText, want)
	}
}

// A config that declares [server] public_key trusts only that key: a manifest signed with another is refused, by the
// subcommand and by a worker run alike, before anything in it is used.
func TestAManifestSignedWithAKeyOtherThanTheConfigsPinIsRefused(t *testing.T) {
	f := newManifestFixture(t)
	raw, err := os.ReadFile(f.configPath)
	if err != nil {
		t.Fatal(err)
	}
	otherPub, _, _ := ed25519.GenerateKey(rand.Reader)
	other := base64.StdEncoding.EncodeToString(otherPub)
	pinned := strings.Replace(string(raw), "url = \"https://coordinator.example.org\"",
		"url = \"https://coordinator.example.org\"\npublic_key = \""+other+"\"", 1)
	if err := os.WriteFile(f.configPath, []byte(pinned), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errText := f.run(t, "--config", f.configPath, "--server", f.serverURL)
	if code != 1 || out != "" || !strings.Contains(errText, "public_key is "+other) {
		t.Fatalf("code %d, stdout %q, stderr %q", code, out, errText)
	}
	_, err = worker.Run(context.Background(), worker.Options{ConfigPath: f.configPath, TreeDir: t.TempDir(), ServerURL: f.serverURL,
		ContributorID: "ada", Keys: worker.ExplicitKey{Seed: "unused"}, Client: f.client})
	if err == nil || !strings.Contains(err.Error(), "refusing it") {
		t.Fatalf("worker.Run with a manifest signed by another key: %v", err)
	}
	// The coordinator's own key is accepted.
	own := base64.StdEncoding.EncodeToString(f.signer.PublicKey())
	if err := os.WriteFile(f.configPath, []byte(strings.Replace(pinned, other, own, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, errText := f.run(t, "--config", f.configPath, "--server", f.serverURL); code != 0 {
		t.Fatalf("the coordinator's own key: code %d, stderr %q", code, errText)
	}
}

func TestManifestNeedsAConfigAndAReachableCoordinator(t *testing.T) {
	f := newManifestFixture(t)
	if code, _, errText := f.run(t); code != 2 || !strings.Contains(errText, "--config") {
		t.Fatalf("no config: code %d, %q", code, errText)
	}
	if code, _, _ := f.run(t, "--config", f.configPath, "extra"); code != 2 {
		t.Fatalf("a positional argument: code %d", code)
	}
	if code, out, _ := f.run(t, "--config", f.configPath, "--server", f.serverURL+"/nowhere"); code != 1 || out != "" {
		t.Fatalf("an unreachable manifest: code %d, stdout %q", code, out)
	}
}
