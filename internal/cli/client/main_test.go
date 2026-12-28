package client

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/assets"
	"reddington/internal/platform"
)

func testEnv(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("APPDATA", dir)
	t.Setenv("XDG_CONFIG_HOME", dir)
	t.Setenv("HOME", dir)
	return dir
}

func signManifest(t *testing.T, payload string) SignedManifest {
	t.Helper()
	// Deterministic so the signed key matches the pin declared by the shared
	// config fixtures; pin tests need a stable key to compare against.
	return signManifestWithKey(t, testSigningKey(testPinnedSigningSeedByte), payload)
}

func mustFingerprint(t *testing.T, server string) string {
	t.Helper()
	fp, err := fingerprintOf(server)
	if err != nil {
		t.Fatal(err)
	}
	return fp
}

type fakeRepoFetcher struct {
	responses map[string][]byte
	calls     []string
}

func (f *fakeRepoFetcher) FetchConfig(_ context.Context, ref string) ([]byte, error) {
	f.calls = append(f.calls, ref)
	if body, ok := f.responses[ref]; ok {
		return body, nil
	}
	return []byte{}, nil
}

type mapAssetFetcher struct {
	responses map[string][]byte
}

func (f mapAssetFetcher) Open(_ context.Context, ref string) (io.ReadCloser, error) {
	body, ok := f.responses[ref]
	if !ok {
		return nil, fmt.Errorf("no local response for asset ref")
	}
	return io.NopCloser(bytes.NewReader(body)), nil
}

type panicRepoFetcher struct{}

func (panicRepoFetcher) FetchConfig(context.Context, string) ([]byte, error) {
	panic("network access during offline startup")
}

type panicManifestFetcher struct{}

func (panicManifestFetcher) FetchManifest(context.Context, string, string, string) (SignedManifest, error) {
	panic("manifest fetch during offline startup")
}

type fakeManifestFetcher struct {
	env      SignedManifest
	server   string
	project  string
	configID string
}

func (f *fakeManifestFetcher) FetchManifest(_ context.Context, server, project, configHash string) (SignedManifest, error) {
	f.server, f.project, f.configID = server, project, configHash
	return f.env, nil
}

func writeLocalFixture(t *testing.T, path string, data []byte) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestResolveSettingsPrecedence(t *testing.T) {
	noEnv := func(string) string { return "" }
	envBoth := func(key string) string {
		switch key {
		case "REDDINGTON_REPO":
			return "env-repo"
		case "REDDINGTON_SERVER":
			return "https://env.example"
		}
		return ""
	}
	fake := &fakeRepoFetcher{responses: map[string][]byte{}}
	r := &resolver{Env: envBoth, Local: localConfig{Repo: "local-repo", Server: "https://local.example"}, FetchRepoConfig: fake.FetchConfig}

	s, err := r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Repo != "env-repo" || s.Server != "https://env.example" {
		t.Fatalf("env should beat local: %+v", s)
	}

	r.Opts.Repo = "cli-repo"
	r.Opts.Server = "https://cli.example"
	s, err = r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Repo != "cli-repo" || s.Server != "https://cli.example" {
		t.Fatalf("CLI should beat env: %+v", s)
	}

	r.Opts.Repo, r.Opts.Server = "", ""
	r.Env = noEnv
	s, err = r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Repo != "local-repo" || s.Server != "https://local.example" {
		t.Fatalf("local should beat repo config: %+v", s)
	}

	repo := "https://github.com/owner/project"
	fake.responses[repo] = []byte("[project]\nid = \"from-repo\"\n[server]\nurl = \"https://repo.example\"\n")
	r.Local = localConfig{Repo: repo}
	s, err = r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Server != "https://repo.example" {
		t.Fatalf("repo config should be used: %+v", s)
	}
	if s.ProjectID != "from-repo" {
		t.Fatalf("project id from repo config: %+v", s.ProjectID)
	}
	if s.ConfigHash != shaHex(fake.responses[repo]) {
		t.Fatalf("config hash %s", s.ConfigHash)
	}

	r.Local = localConfig{}
	s, err = r.Resolve(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if s.Repo != defaultRepo {
		t.Fatalf("default repo %q", s.Repo)
	}
}

func TestServerTrustPinAndCredentialStripping(t *testing.T) {
	testEnv(t)
	server := "https://user:TOPSECRET@coordinator.example:7071"
	clean, err := normalizeServerURL(server)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(clean, "TOPSECRET") || strings.Contains(clean, "user@") {
		t.Fatalf("credentials survived normalisation: %s", clean)
	}
	fp := mustFingerprint(t, clean)
	if fp != mustFingerprint(t, server) {
		t.Fatal("fingerprint must ignore userinfo")
	}
	s := settings{
		Server: clean, Fingerprint: fp, ProjectID: "p",
		Pinned:    map[string]string{},
		LocalPath: filepath.Join(testStateDir(t), "local.json"),
	}
	if err := checkTrust(s, ""); err == nil || !strings.Contains(err.Error(), fp) {
		t.Fatalf("first use must demand fingerprint, got %v", err)
	}
	if err := checkTrust(s, "not-the-fingerprint"); err == nil {
		t.Fatal("wrong fingerprint accepted")
	}
	if err := checkTrust(s, fp); err != nil {
		t.Fatalf("explicit confirmation: %v", err)
	}
	if err := persistTrust(s); err != nil {
		t.Fatal(err)
	}
	local, err := loadLocalConfig(s.LocalPath)
	if err != nil {
		t.Fatal(err)
	}
	if local.Pinned[clean] != fp {
		t.Fatalf("pin not stored: %+v", local)
	}
	stored, err := os.ReadFile(s.LocalPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(stored, []byte("TOPSECRET")) {
		t.Fatal("credential written into state")
	}

	s.Pinned = local.Pinned
	if err := checkTrust(s, ""); err != nil {
		t.Fatalf("pinned server should be trusted silently: %v", err)
	}
	changed := settings{Server: "https://other.example", Fingerprint: mustFingerprint(t, "https://other.example"), Pinned: local.Pinned}
	if err := checkTrust(changed, ""); err == nil {
		t.Fatal("changed server must be re-approved")
	}
	if err := checkTrust(changed, changed.Fingerprint); err != nil {
		t.Fatalf("re-approval: %v", err)
	}
}

func testStateDir(t *testing.T) string {
	t.Helper()
	dir, err := platform.StateDir("reddington-client-trust")
	if err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestVerifySignedManifestRejectsTampering(t *testing.T) {
	configHash := shaHex([]byte("config"))
	payload := fmt.Sprintf(`{"project_id":"p","config_hash":"%s","hash_version":2,"asset_manifest_url":"https://assets.example/a.json"}`, configHash)
	env := signManifest(t, payload)
	view, err := verifyManifest(env, "p", configHash, testPinnedPublicKeyB64)
	if err != nil {
		t.Fatalf("valid manifest: %v", err)
	}
	if view.AssetManifestURL != "https://assets.example/a.json" {
		t.Fatalf("view: %+v", view)
	}
	bad := env
	bad.Signature = append([]byte(nil), env.Signature...)
	bad.Signature[0] ^= 0xff
	if _, err := verifyManifest(bad, "p", configHash, testPinnedPublicKeyB64); err == nil || !strings.Contains(strings.ToLower(err.Error()), "signature") {
		t.Fatalf("tampered signature accepted: %v", err)
	}
	wrongProject := signManifest(t, fmt.Sprintf(`{"project_id":"other","config_hash":"%s"}`, configHash))
	if _, err := verifyManifest(wrongProject, "p", configHash, testPinnedPublicKeyB64); err == nil || !strings.Contains(strings.ToLower(err.Error()), "project") {
		t.Fatalf("wrong project accepted: %v", err)
	}
	noVersion := signManifest(t, fmt.Sprintf(`{"project_id":"p","config_hash":"%s","asset_manifest_url":"https://assets.example/a.json"}`, configHash))
	if _, err := verifyManifest(noVersion, "p", configHash, testPinnedPublicKeyB64); err == nil || !strings.Contains(err.Error(), "hash version") {
		t.Fatalf("a manifest with no hash version was accepted: %v", err)
	}
	wrongHash := signManifest(t, `{"project_id":"p","config_hash":"old"}`)
	if _, err := verifyManifest(wrongHash, "p", configHash, testPinnedPublicKeyB64); err == nil || !strings.Contains(strings.ToLower(err.Error()), "config") {
		t.Fatalf("stale config accepted: %v", err)
	}
}

func TestFullOfflinePathWithLocalAssetSource(t *testing.T) {
	testEnv(t)
	name := "reddington-client-offline"
	root := t.TempDir()
	payload := []byte("asset bytes")
	writeLocalFixture(t, filepath.Join(root, "asset.bin"), payload)
	manifest := fmt.Sprintf(`{"asset.bin":{"url":"asset.bin","sha256":"%s","size":%d}}`, shaHex(payload), len(payload))
	manifestPath := filepath.Join(root, "assets.json")
	writeLocalFixture(t, manifestPath, []byte(manifest))

	server := "https://user:TOPSECRET@coordinator.example:7071"
	clean, err := normalizeServerURL(server)
	if err != nil {
		t.Fatal(err)
	}
	local := localConfig{
		Repo: "https://github.com/owner/project", Server: server,
		ProjectID: "proj", ConfigHash: "hash-1", HashVersion: 2,
		Pinned:        map[string]string{clean: mustFingerprint(t, clean)},
		AssetManifest: manifestPath, AssetRoot: root,
	}
	a := &app{
		App: name, RepoFetcher: panicRepoFetcher{}, ManifestFetcher: panicManifestFetcher{},
		LocalConfig: &local,
	}
	var out, errOut bytes.Buffer
	if err := a.Run(context.Background(), []string{"--once"}, &out, &errOut); err != nil {
		t.Fatalf("offline run: %v\nstdout: %s\nstderr: %s", err, out.String(), errOut.String())
	}
	target, err := platform.AssetDir(name, "proj", "hash-1", "asset.bin")
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(target)
	if err != nil || string(data) != string(payload) {
		t.Fatalf("asset not installed offline: %q, %v", data, err)
	}
	if !strings.Contains(out.String(), "asset.bin") {
		t.Fatalf("no status output: %s", out.String())
	}
	if strings.Contains(out.String()+errOut.String(), "TOPSECRET") {
		t.Fatal("credential printed")
	}
}

func TestSignedManifestDrivesAssetInstall(t *testing.T) {
	testEnv(t)
	name := "reddington-client-online"
	repo := "https://github.com/owner/project"
	config := []byte("[project]\nid = \"proj\"\n[server]\nurl = \"https://coordinator.example\"\n")
	hash := shaHex(config)
	assetURL := "https://assets.example/remote.bin"
	payload := []byte("remote asset bytes")
	assetManifest := fmt.Sprintf(`{"remote.bin":{"url":"%s","sha256":"%s","size":%d}}`, assetURL, shaHex(payload), len(payload))
	manifestURL := "https://assets.example/assets.json"
	repoFetcher := &fakeRepoFetcher{responses: map[string][]byte{repo: config, manifestURL: []byte(assetManifest)}}
	env := signManifest(t, fmt.Sprintf(`{"project_id":"proj","config_hash":"%s","hash_version":2,"asset_manifest_url":"%s"}`, hash, manifestURL))
	mf := &fakeManifestFetcher{env: env}
	server := "https://coordinator.example"
	local := localConfig{Repo: repo, Server: server, ProjectID: "proj", ConfigHash: hash, HashVersion: 2, Pinned: map[string]string{server: mustFingerprint(t, server)}}
	a := &app{
		App: name, RepoFetcher: repoFetcher, ManifestFetcher: mf, LocalConfig: &local,
		AssetFetcher: mapAssetFetcher{responses: map[string][]byte{assetURL: payload}},
	}

	var out, errOut bytes.Buffer
	if err := a.Run(context.Background(), []string{"--once"}, &out, &errOut); err != nil {
		t.Fatalf("run: %v\n%s\n%s", err, out.String(), errOut.String())
	}
	target, _ := platform.AssetDir(name, "proj", hash, "remote.bin")
	data, err := os.ReadFile(target)
	if err != nil || string(data) != string(payload) {
		t.Fatalf("asset not installed: %q, %v", data, err)
	}
	if mf.project != "proj" || mf.configID != hash || mf.server != server {
		t.Fatalf("manifest request: %+v", mf)
	}
	if !strings.Contains(strings.Join(repoFetcher.calls, " "), manifestURL) {
		t.Fatalf("asset manifest not fetched: %v", repoFetcher.calls)
	}

	// A tampered signature fails closed, with no new asset installed.
	badName := "reddington-client-tampered"
	badEnv := env
	badEnv.Signature = append([]byte(nil), env.Signature...)
	badEnv.Signature[0] ^= 0xff
	badLocal := local
	a2 := &app{
		App: badName, RepoFetcher: &fakeRepoFetcher{responses: repoFetcher.responses},
		ManifestFetcher: &fakeManifestFetcher{env: badEnv}, LocalConfig: &badLocal,
		AssetFetcher: mapAssetFetcher{responses: map[string][]byte{assetURL: payload}},
	}
	err = a2.Run(context.Background(), []string{"--once"}, &bytes.Buffer{}, &bytes.Buffer{})
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "signature") {
		t.Fatalf("tampered manifest accepted: %v", err)
	}
	badTarget, _ := platform.AssetDir(badName, "proj", hash, "remote.bin")
	if _, err := os.Stat(badTarget); !os.IsNotExist(err) {
		t.Fatal("asset installed from tampered manifest")
	}
}

func TestStatusPageListsAssetsAndPreviewsTidy(t *testing.T) {
	testEnv(t)
	var calls []bool
	page := &statusPage{
		Project: "<script>alert(1)</script>", Server: "https://example.com",
		Assets: []assets.InstalledAsset{{Name: "asset.bin", Size: 3}},
		Tidy: func(dryRun bool) (assets.TidyReport, error) {
			calls = append(calls, dryRun)
			return assets.TidyReport{Removed: []string{"proj/h/asset.bin"}, ReclaimedBytes: 3}, nil
		},
	}
	h := page.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	body := rec.Body.String()
	if rec.Code != http.StatusOK {
		t.Fatalf("status code %d", rec.Code)
	}
	for _, want := range []string{"&lt;script&gt;", "example.com", "asset.bin", "3 bytes", "/tidy"} {
		if !strings.Contains(body, want) {
			t.Fatalf("status page missing %q: %s", want, body)
		}
	}
	if strings.Contains(body, "<script>alert") {
		t.Fatal("status page injected script")
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/tidy", nil))
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "3 bytes") || !strings.Contains(rec.Body.String(), "confirm") {
		t.Fatalf("preview missing: %d %s", rec.Code, rec.Body.String())
	}

	rec = httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/tidy", strings.NewReader("confirm=1"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "3 bytes") {
		t.Fatalf("confirm result: %d %s", rec.Code, rec.Body.String())
	}
	if len(calls) != 2 || !calls[0] || calls[1] {
		t.Fatalf("tidy calls = %+v, want [true false]", calls)
	}

	ln, err := listenStatus(0, h)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if !strings.HasPrefix(ln.Addr().String(), "127.0.0.1:") {
		t.Fatalf("status server bound to %s, want loopback only", ln.Addr())
	}
}

func TestTidyFlagPreviewsBeforeDeleting(t *testing.T) {
	testEnv(t)
	name := "reddington-client-tidy"
	root := t.TempDir()
	payload := []byte("tidy me")
	writeLocalFixture(t, filepath.Join(root, "x.bin"), payload)
	inst := assets.Installer{App: name, Fetcher: assets.FileFetcher{Root: root}}
	if _, err := inst.Install(context.Background(), "p", "h", assets.AssetManifest{Name: "x.bin", URL: "x.bin", SHA256: shaHex(payload), Size: int64(len(payload))}); err != nil {
		t.Fatal(err)
	}
	target, _ := platform.AssetDir(name, "p", "h", "x.bin")
	stateDir, _ := platform.StateDir(name)
	stateFile := filepath.Join(stateDir, "local.json")
	writeLocalFixture(t, stateFile, []byte(`{}`))

	a := &app{App: name, LocalConfig: &localConfig{}}
	var preview bytes.Buffer
	if err := a.Run(context.Background(), []string{"--tidy"}, &preview, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(preview.String()), "preview") {
		t.Fatalf("dry run output: %s", preview.String())
	}
	if _, err := os.Stat(target); err != nil {
		t.Fatal("preview deleted assets")
	}
	var applied bytes.Buffer
	if err := a.Run(context.Background(), []string{"--tidy", "--confirm-tidy"}, &applied, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.ToLower(applied.String()), "reclaimed") {
		t.Fatalf("applied output: %s", applied.String())
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("confirmed tidy did not delete assets")
	}
	if _, err := os.Stat(stateFile); err != nil {
		t.Fatal("tidy touched state")
	}
}

func TestRawRepoConfigURLDerivation(t *testing.T) {
	github, err := rawRepoConfigURL("https://github.com/jaytheham/body-harvest-decompilation")
	if err != nil {
		t.Fatal(err)
	}
	want := "https://raw.githubusercontent.com/jaytheham/body-harvest-decompilation/HEAD/.reddington/config.toml"
	if github != want {
		t.Fatalf("github raw URL %q, want %q", github, want)
	}
	generic, err := rawRepoConfigURL("https://git.example.com/team/project")
	if err != nil || generic != "https://git.example.com/team/project/.reddington/config.toml" {
		t.Fatalf("generic raw URL %q, %v", generic, err)
	}
	withSecret, err := rawRepoConfigURL("https://user:TOPSECRET@git.example.com/team/project")
	if err != nil || strings.Contains(withSecret, "TOPSECRET") {
		t.Fatalf("credential leaked into raw URL: %q, %v", withSecret, err)
	}
	if _, err := rawRepoConfigURL("http://evil.example/team/project"); err == nil {
		t.Fatal("non-loopback http repo accepted")
	}
	if _, err := rawRepoConfigURL("http://127.0.0.1:8080/team/project"); err != nil {
		t.Fatalf("loopback http rejected: %v", err)
	}
}

func TestDisplayURLRedactsCredentialsOnMalformedURL(t *testing.T) {
	got := displayURL("https://user:TOPSECRET@host:not-a-port/x")
	if strings.Contains(got, "TOPSECRET") {
		t.Fatalf("credential printed: %q", got)
	}
}

func TestRunRequiresExplicitTrustThenRemembersPin(t *testing.T) {
	testEnv(t)
	name := "reddington-client-trust-run"
	root := t.TempDir()
	payload := []byte("trusted bytes")
	writeLocalFixture(t, filepath.Join(root, "asset.bin"), payload)
	manifestPath := filepath.Join(root, "assets.json")
	writeLocalFixture(t, manifestPath, []byte(fmt.Sprintf(`{"asset.bin":{"url":"asset.bin","sha256":"%s","size":%d}}`, shaHex(payload), len(payload))))
	server := "https://user:TOPSECRET@coordinator.example:7071"
	clean, err := normalizeServerURL(server)
	if err != nil {
		t.Fatal(err)
	}
	local := localConfig{
		Repo: "https://github.com/owner/project", Server: server,
		ProjectID: "proj", ConfigHash: "hash-1", HashVersion: 2,
		AssetManifest: manifestPath, AssetRoot: root,
	}
	first := &app{App: name, RepoFetcher: panicRepoFetcher{}, ManifestFetcher: panicManifestFetcher{}, LocalConfig: &local}
	var out bytes.Buffer
	err = first.Run(context.Background(), []string{"--once"}, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "trust") {
		t.Fatalf("first use should demand trust: %v", err)
	}
	if out.Len() > 0 && strings.Contains(out.String(), "TOPSECRET") {
		t.Fatal("credential in trust prompt")
	}

	fp := mustFingerprint(t, clean)
	if err := first.Run(context.Background(), []string{"--once", "--trust-server-fingerprint", fp}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("approved run: %v", err)
	}
	stateDir, err := platform.StateDir(name)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := os.ReadFile(filepath.Join(stateDir, "local.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(stored), fp) || strings.Contains(string(stored), "TOPSECRET") {
		t.Fatalf("state file: %s", stored)
	}

	// A fresh process reads its settings and pin from StateDir with no flags
	// and no network access.
	resumed := &app{App: name, RepoFetcher: panicRepoFetcher{}, ManifestFetcher: panicManifestFetcher{}}
	if err := resumed.Run(context.Background(), []string{"--once"}, &bytes.Buffer{}, &bytes.Buffer{}); err != nil {
		t.Fatalf("resume from state: %v", err)
	}
}

func TestParseOptionsDefaultsAndFlags(t *testing.T) {
	opts, err := parseOptions([]string{"--repo", "r", "--server", "s", "--status-port", "9090", "--once", "--trust-server-fingerprint", "fp"}, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if opts.Repo != "r" || opts.Server != "s" || opts.StatusPort != 9090 || !opts.Once || opts.TrustFP != "fp" {
		t.Fatalf("options: %+v", opts)
	}
	opts, err = parseOptions(nil, &bytes.Buffer{})
	if err != nil {
		t.Fatal(err)
	}
	if opts.StatusPort != 7070 {
		t.Fatalf("default port %d", opts.StatusPort)
	}
}
