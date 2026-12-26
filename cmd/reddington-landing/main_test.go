package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/landing"
	"reddington/internal/platform"
	"reddington/internal/server"
	"reddington/internal/settings"
)

// quiet is a tool runner under which every project tool passes.
type quiet struct{}

func (quiet) Run(context.Context, string, landing.Command) (string, int, error) { return "", 0, nil }

func env(pairs ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return func(name string) string { return m[name] }
}

func runApp(a *app, args ...string) (int, string, string) {
	var out, errb bytes.Buffer
	code := a.run(context.Background(), args, &out, &errb)
	return code, out.String(), errb.String()
}

func gitIn(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_AUTHOR_NAME=Setup", "GIT_AUTHOR_EMAIL=setup@example.invalid",
		"GIT_COMMITTER_NAME=Setup", "GIT_COMMITTER_EMAIL=setup@example.invalid")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

// project makes a bare remote, and a batch folder with one function in it.
func project(t *testing.T) (remote, batch string) {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	t.Setenv("GIT_CONFIG_GLOBAL", os.DevNull)
	t.Setenv("GIT_CONFIG_NOSYSTEM", "1")
	root := t.TempDir()
	remote = filepath.Join(root, "remote.git")
	gitIn(t, root, "init", "--bare", "--initial-branch=main", remote)
	seed := filepath.Join(root, "seed")
	gitIn(t, root, "init", "--initial-branch=main", seed)
	for name, body := range map[string]string{"STATUS.md": "# Status\n", "src/.gitkeep": ""} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(seed, name)), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(seed, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	gitIn(t, seed, "add", "-A")
	gitIn(t, seed, "commit", "-q", "-m", "chore: seed")
	gitIn(t, seed, "push", "-q", remote, "main")

	batch = filepath.Join(root, "batch")
	if err := os.MkdirAll(filepath.Join(batch, "accepted"), 0o750); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"accepted.csv": "address,size,kind,form,flags,file\n0x00401000,6,get,x,-3,demo_00401000.cpp\n",
		filepath.Join("accepted", "demo_00401000.cpp"): "// 0x00401000 MATCH flags=-3 size=6\nint fn_00401000() { return 1; }\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(batch, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return remote, batch
}

func baseArgs(remote, batch, work string) []string {
	return []string{"--batch", batch, "--release-tag", "v1.2.3", "--project", "demo", "--repo", "o/r", "--remote", remote,
		"--workdir", work, "--credit-login", "handle", "--credit-name", "Fleet Credit",
		"--credit-email", "1+handle@users.noreply.example", "--bot-name", "Landing Bot", "--bot-email", "bot@users.noreply.example"}
}

func TestADryRunLandsInTheWorkingCopyOnlyAndPrintsAReport(t *testing.T) {
	remote, batch := project(t)
	work := filepath.Join(t.TempDir(), "work")
	code, out, errText := runApp(&app{Lookup: env(), Tools: quiet{}}, baseArgs(remote, batch, work)...)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errText)
	}
	var rep landing.Report
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if rep.Real || rep.Merged || len(rep.Landed) != 1 || rep.Landed[0].Address != "0x00401000" || rep.ReleaseTag != "v1.2.3" {
		t.Fatalf("report = %+v", rep)
	}
	if got := gitIn(t, remote, "branch", "--list"); strings.Contains(got, "landing") {
		t.Fatalf("a dry run pushed: %q", got)
	}
	if strings.Contains(out, work) || strings.Contains(out, batch) {
		t.Fatalf("the report holds a local path:\n%s", out)
	}
}

func TestTheDefaultToolsAreThoseOfReddingtonTools(t *testing.T) {
	o, err := (values{statusCommand: settings.LandingStatusCommand.Default}).options()
	if err != nil {
		t.Fatal(err)
	}
	labels := func(cs []landing.Command) string {
		var out []string
		for _, c := range cs {
			out = append(out, c.Label())
		}
		return strings.Join(out, ", ")
	}
	if got := labels(o.Project.Write); got != "reddington-tools function-list" {
		t.Errorf("write commands: %s", got)
	}
	if got := o.Project.Status.Label(); got != "reddington-tools progress" {
		t.Errorf("status command: %s", got)
	}
	if got := labels(o.Project.Checks); got != "reddington-tools public-check, reddington-tools progress, reddington-tools function-list" {
		t.Errorf("checks: %s", got)
	}
	if got := strings.Join(o.Project.Checks[0], " "); got != "reddington-tools public-check --history" {
		t.Errorf("first check: %s", got)
	}
	// An operator's own commands replace the defaults, so a project that keeps its scripts keeps them.
	own, err := (values{statusCommand: "python3 -I tools/progress.py --status STATUS.md", checkCommands: []string{"make check"}}).options()
	if err != nil || labels(own.Project.Checks) != "make" || own.Project.Status.Label() != "progress.py" {
		t.Errorf("own commands: %v, %v", own.Project, err)
	}
}

func TestEverySettingCanComeFromTheEnvironmentExceptTheRealOptIn(t *testing.T) {
	remote, batch := project(t)
	work := filepath.Join(t.TempDir(), "work")
	e := env("REDDINGTON_LANDING_PROJECT", "demo", "REDDINGTON_LANDING_REPO", "o/r", "REDDINGTON_LANDING_REMOTE", remote,
		"REDDINGTON_LANDING_WORKDIR", work, "REDDINGTON_LANDING_CREDIT_LOGIN", "handle", "REDDINGTON_LANDING_CREDIT_NAME", "Fleet Credit",
		"REDDINGTON_LANDING_CREDIT_EMAIL", "1+handle@users.noreply.example", "REDDINGTON_LANDING_BOT_NAME", "Landing Bot",
		"REDDINGTON_LANDING_BOT_EMAIL", "bot@users.noreply.example", "REDDINGTON_LANDING_LIMIT", "3")
	code, out, errText := runApp(&app{Lookup: e, Tools: quiet{}}, "--batch", batch, "--release-tag", "v1.2.3")
	if code != 0 || !strings.Contains(out, `"landed"`) {
		t.Fatalf("exit %d: %s\n%s", code, errText, out)
	}
	// The real opt-in is a flag only: the environment cannot switch it on.
	e2 := env("REDDINGTON_LANDING_REAL", "true")
	if code, _, _ := runApp(&app{Lookup: e2, Tools: quiet{}}, "--batch", batch); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

func TestMissingSettingsAreNamedAndNothingRuns(t *testing.T) {
	code, out, errText := runApp(&app{Lookup: env(), Tools: quiet{}}, "--batch", "x")
	if code != 2 || out != "" {
		t.Fatalf("exit %d, out %q", code, out)
	}
	for _, want := range []string{"--release-tag", "--project", "--repo", "--remote", "--workdir", "--credit-login", "--bot-email"} {
		if !strings.Contains(errText, want) {
			t.Errorf("the error does not name %s: %s", want, errText)
		}
	}
}

func TestARealRunNeedsTheForgeTheLedgerAndAPlaceForTheToken(t *testing.T) {
	remote, batch := project(t)
	args := append(baseArgs(remote, batch, filepath.Join(t.TempDir(), "w")), "--real")
	code, _, errText := runApp(&app{Lookup: env(), Tools: quiet{}}, args...)
	if code != 2 || !strings.Contains(errText, "--api-url") || !strings.Contains(errText, "--server-url") ||
		!strings.Contains(errText, "--config-hash") || !strings.Contains(errText, "--verifier-seed-file") {
		t.Fatalf("exit %d: %s", code, errText)
	}
	full := append([]string{}, args...)
	full = append(full, "--api-url", "https://api.example.invalid", "--server-url", "http://127.0.0.1:1", "--config-hash",
		strings.Repeat("a", 64), "--verifier-seed-file", filepath.Join(t.TempDir(), "seed"))
	if code, _, errText := runApp(&app{Lookup: env(), Tools: quiet{}}, full...); code != 2 || !strings.Contains(errText, "token") {
		t.Fatalf("exit %d: %s", code, errText)
	}
}

func TestAnUnreadableBatchIsAFailureAndTheTokenNeverShows(t *testing.T) {
	remote, _ := project(t)
	args := baseArgs(remote, filepath.Join(t.TempDir(), "nothing"), filepath.Join(t.TempDir(), "w"))
	args = append(args, "--token-env", "MY_FORGE_TOKEN")
	code, out, errText := runApp(&app{Lookup: env("MY_FORGE_TOKEN", "tok-secret-value"), Tools: quiet{}}, args...)
	if code != 1 {
		t.Fatalf("exit %d, want 1: %s", code, errText)
	}
	if strings.Contains(out+errText, "tok-secret-value") {
		t.Fatal("the token was printed")
	}
}

func TestATargetNeedsAFamily(t *testing.T) {
	remote, batch := project(t)
	args := append(baseArgs(remote, batch, filepath.Join(t.TempDir(), "w")), "--target", "x.exe")
	if code, _, errText := runApp(&app{Lookup: env(), Tools: quiet{}}, args...); code != 2 || !strings.Contains(errText, "--family") {
		t.Fatalf("exit %d: %s", code, errText)
	}
}

func TestAnUnknownForgeIsRefused(t *testing.T) {
	remote, batch := project(t)
	args := append(baseArgs(remote, batch, filepath.Join(t.TempDir(), "w")), "--forge", "svn")
	if code, _, _ := runApp(&app{Lookup: env(), Tools: quiet{}}, args...); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}

// projectConfig is a project's .reddington/config.toml. pin is its [server] public_key, none when empty.
func projectConfig(pin ed25519.PublicKey) string {
	key := ""
	if pin != nil {
		key = "public_key = \"" + base64.StdEncoding.EncodeToString(pin) + "\"\n"
	}
	return `[project]
id = "demo"
repo = "https://github.com/example/demo"
base_commit = "0123456789abcdef0123456789abcdef01234567"

[rom]
name = "game.rom"
sha256 = ["1111111111111111111111111111111111111111111111111111111111111111"]

[server]
url = "https://coordinator.example.org"
` + key + `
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
`
}

// withConfig commits the project's config, pinning the given key, to the base branch of remote.
func withConfig(t *testing.T, remote string, pin ed25519.PublicKey) {
	t.Helper()
	clone := filepath.Join(t.TempDir(), "clone")
	gitIn(t, filepath.Dir(clone), "clone", "-q", remote, clone)
	if err := os.MkdirAll(filepath.Join(clone, ".reddington"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(clone, ".reddington", "config.toml"), []byte(projectConfig(pin)), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, clone, "add", "-A")
	gitIn(t, clone, "commit", "-q", "-m", "chore: the project's config")
	gitIn(t, clone, "push", "-q", "origin", "main")
}

// coordinator serves a registration with the given labels and returns its URL, project id, config hash and the key it signs with.
func coordinator(t *testing.T, labels []string) (url, projectID, hash string, key ed25519.PublicKey) {
	t.Helper()
	signer, err := server.GenerateSigner()
	if err != nil {
		t.Fatal(err)
	}
	srv, err := server.New(server.Config{ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60},
		server.WithSigner(signer))
	if err != nil {
		t.Fatal(err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	projectID, hash = "demo", strings.Repeat("a", 64)
	if err := srv.RegisterFull(server.Registration{ProjectID: projectID, ConfigHash: hash, HashVersion: 2, Repo: "https://example.invalid/o/r",
		BaseCommit: strings.Repeat("b", 40), PublicKey: pub, ShardCount: 4, PRLabels: labels}); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts.URL, projectID, hash, signer.PublicKey()
}

// realArgs are the arguments of a real run against a coordinator and a forge at the given URLs.
func realArgs(t *testing.T, remote, batch, coordinatorURL, hash, forgeURL string) []string {
	t.Helper()
	_, seed, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	seedFile := filepath.Join(t.TempDir(), "seed")
	if err := platform.WriteFileAtomicOwnerOnly(seedFile, []byte(base64.StdEncoding.EncodeToString(seed.Seed()))); err != nil {
		t.Fatal(err)
	}
	return append(baseArgs(remote, batch, filepath.Join(t.TempDir(), "w")), "--real", "--forge", "gitea", "--api-url", forgeURL,
		"--server-url", coordinatorURL, "--config-hash", hash, "--verifier-seed-file", seedFile, "--token-env", "FORGE_TOKEN")
}

func TestARealRunWithNoLabelsInTheProjectsConfigStopsBeforeThePush(t *testing.T) {
	remote, batch := project(t)
	url, _, hash, key := coordinator(t, nil)
	withConfig(t, remote, key)
	args := realArgs(t, remote, batch, url, hash, "http://127.0.0.1:1")
	code, _, errText := runApp(&app{Lookup: env("FORGE_TOKEN", "tok-secret-value"), Tools: quiet{}}, args...)
	if code != 1 || !strings.Contains(errText, "pr_labels") || strings.Contains(errText, "tok-secret-value") {
		t.Fatalf("exit %d: %s", code, errText)
	}
	if got := gitIn(t, remote, "branch", "--list"); strings.Contains(got, "landing") {
		t.Fatalf("something was pushed: %q", got)
	}
}

func TestARealRunRefusesAManifestSignedByAKeyOtherThanTheOneTheConfigPins(t *testing.T) {
	remote, batch := project(t)
	url, _, hash, _ := coordinator(t, []string{"minor", "type/feature"})
	otherPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	withConfig(t, remote, otherPub) // the project pins a key that is not the coordinator's
	args := realArgs(t, remote, batch, url, hash, "http://127.0.0.1:1")
	code, _, errText := runApp(&app{Lookup: env("FORGE_TOKEN", "tok-secret-value"), Tools: quiet{}}, args...)
	if code != 1 || !strings.Contains(errText, "public_key is") || !strings.Contains(errText, "refusing it") || strings.Contains(errText, "tok-secret-value") {
		t.Fatalf("exit %d: %s", code, errText)
	}
	if got := gitIn(t, remote, "branch", "--list"); strings.Contains(got, "landing") {
		t.Fatalf("something was pushed: %q", got)
	}
}

func TestARealRunWhoseConfigPinsNoKeyRefusesToStartBeforeThePush(t *testing.T) {
	remote, batch := project(t)
	url, _, hash, _ := coordinator(t, []string{"minor", "type/feature"})
	withConfig(t, remote, nil)
	args := realArgs(t, remote, batch, url, hash, "http://127.0.0.1:1")
	code, _, errText := runApp(&app{Lookup: env("FORGE_TOKEN", "tok-secret-value"), Tools: quiet{}}, args...)
	if code != 1 || !strings.Contains(errText, "public_key") || strings.Contains(errText, "tok-secret-value") {
		t.Fatalf("exit %d: %s", code, errText)
	}
	if got := gitIn(t, remote, "branch", "--list"); strings.Contains(got, "landing") {
		t.Fatalf("something was pushed: %q", got)
	}
}

func TestARealRunStopsBeforeThePushWhenTheForgeLacksALabelOfTheConfig(t *testing.T) {
	remote, batch := project(t)
	url, _, hash, key := coordinator(t, []string{"minor", "type/feature"})
	withConfig(t, remote, key)
	forge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/labels":
			_, _ = fmt.Fprint(w, `[{"id":1,"name":"minor"}]`)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(forge.Close)
	args := realArgs(t, remote, batch, url, hash, forge.URL)
	code, _, errText := runApp(&app{Lookup: env("FORGE_TOKEN", "tok-secret-value"), Tools: quiet{}}, args...)
	if code != 1 || !strings.Contains(errText, "type/feature") || strings.Contains(errText, "tok-secret-value") {
		t.Fatalf("exit %d: %s", code, errText)
	}
	if got := gitIn(t, remote, "branch", "--list"); strings.Contains(got, "landing") {
		t.Fatalf("something was pushed: %q", got)
	}
}
