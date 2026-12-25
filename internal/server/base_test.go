package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/projectcheck"
	"reddington/internal/projectcheck/projecttest"
	"reddington/internal/protocol"
)

// gitRun runs git in dir with a fixed identity, no signing and no user configuration, and returns its trimmed output.
func gitRun(t *testing.T, dir string, args ...string) string {
	t.Helper()
	full := append([]string{"-c", "user.name=Test", "-c", "user.email=test@example.invalid", "-c", "commit.gpgsign=false",
		"-c", "core.autocrlf=false", "-c", "init.defaultBranch=main"}, args...)
	cmd := exec.Command("git", full...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL="+os.DevNull)
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	if err := cmd.Run(); err != nil {
		t.Fatalf("git %s: %v: %s", strings.Join(args, " "), err, errOut.String())
	}
	return strings.TrimSpace(out.String())
}

// baseFixture is a project whose repository is a local git repository: the committed config and lists of projecttest, the
// host copy of the config (the same file, in that repository's working tree) and a verifier key.
type baseFixture struct {
	root     string
	cfgPath  string
	hash     string
	state    string
	pubB64   string
	verB64   string
	verifier ed25519.PrivateKey
	first    string
}

func newBaseFixture(t *testing.T) *baseFixture {
	t.Helper()
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := projecttest.Write(t, "")
	gitRun(t, root, "init", "--quiet")
	gitRun(t, root, "add", "--all")
	gitRun(t, root, "commit", "--quiet", "-m", "seed")
	cfgPath := projectcheck.ConfigPath(root)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := config.ConfigHash(cfg)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	verPub, verPriv, _ := ed25519.GenerateKey(rand.Reader)
	return &baseFixture{root: root, cfgPath: cfgPath, hash: hash, state: t.TempDir(),
		pubB64: base64.StdEncoding.EncodeToString(pub), verB64: base64.StdEncoding.EncodeToString(verPub),
		verifier: verPriv, first: gitRun(t, root, "rev-parse", "HEAD")}
}

func (f *baseFixture) config(base string) Config {
	return Config{ListenAddress: DefaultListenAddr, StateDir: f.state, LeaseTTLSeconds: 60, Projects: []ProjectConfig{{
		ProjectID: "test-project", ConfigHash: f.hash, HashVersion: 2, Repo: "https://github.com/example/test-decomp",
		BaseCommit: base, PublicKey: f.pubB64, VerifierPublicKey: f.verB64, ConfigPath: f.cfgPath,
	}}}
}

func (f *baseFixture) git() Option {
	return WithGit(GitOptions{AllowLocal: true, Remote: func(string) string { return f.root }})
}

func (f *baseFixture) start(t *testing.T, base string) (*Server, error) {
	t.Helper()
	return New(f.config(base), WithSigner(mustSigner(t)), f.git())
}

func (f *baseFixture) mustStart(t *testing.T, base string) *Server {
	t.Helper()
	srv, err := f.start(t, base)
	if err != nil {
		t.Fatal(err)
	}
	return srv
}

func sum(text string) string {
	h := sha256.Sum256([]byte(text))
	return hex.EncodeToString(h[:])
}

// functionsText is the function list in the working tree.
func (f *baseFixture) functionsText(t *testing.T) string {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(f.root, ".reddington", "functions.toml"))
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

// landText commits the given function list on the current branch and returns the commit. The pins of the config are left as
// they are, which is what a landing does.
func (f *baseFixture) landText(t *testing.T, list string) string {
	t.Helper()
	if err := os.WriteFile(filepath.Join(f.root, ".reddington", "functions.toml"), []byte(list), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, f.root, "add", "--all")
	gitRun(t, f.root, "commit", "--quiet", "-m", "land")
	return gitRun(t, f.root, "rev-parse", "HEAD")
}

// land commits one more function on the current branch, as a landing does, and returns the commit.
func (f *baseFixture) land(t *testing.T, name string) string {
	t.Helper()
	old := f.functionsText(t)
	return f.landText(t, old+fmt.Sprintf("\n[[function]]\nname = %q\nsource = \"src/%s.cpp\"\naddress = \"0x%08x\"\nsize = 6\nflags = \"-3\"\n",
		name, name, 0x500000+len(old)))
}

func (f *baseFixture) signed(claim protocol.BaseClaim, key ed25519.PrivateKey) BaseRequest {
	// Signed the way the landing tool signs it, with the protocol package's canonical form.
	payload, err := protocol.CanonicalJSON(claim)
	if err != nil {
		panic(err)
	}
	return BaseRequest{Claim: claim, Signature: ed25519.Sign(key, payload)}
}

func (f *baseFixture) report(t *testing.T, srv *Server, commit string) *httptest.ResponseRecorder {
	t.Helper()
	return f.send(t, srv, f.signed(protocol.BaseClaim{Project: "test-project", Hash: f.hash, Commit: commit}, f.verifier))
}

func (f *baseFixture) send(t *testing.T, srv *Server, req BaseRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/base", bytes.NewReader(body)))
	return rec
}

func baseEvents(srv *Server) []protocol.LedgerEvent {
	var out []protocol.LedgerEvent
	for _, ev := range srv.LedgerEvents("test-project") {
		if ev.Kind == "base" {
			out = append(out, ev)
		}
	}
	return out
}

func servedBase(t *testing.T, srv *Server, hash string) (manifest, directory string) {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/manifest?project=test-project&hash="+hash, nil))
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("GET /manifest = %d %s", rec.Code, rec.Body.String())
	}
	var m protocol.Manifest
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	rec = httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/projects", nil))
	var projects []PublicProject
	if err := json.Unmarshal(rec.Body.Bytes(), &projects); err != nil || len(projects) != 1 {
		t.Fatalf("GET /projects = %d %s", rec.Code, rec.Body.String())
	}
	return m.BaseCommit, projects[0].BaseCommit
}

func requireBase(t *testing.T, srv *Server, hash, want string) {
	t.Helper()
	if manifest, directory := servedBase(t, srv, hash); manifest != want || directory != want {
		t.Fatalf("the manifest serves base %s and GET /projects %s, want %s", manifest, directory, want)
	}
}

func requireCode(t *testing.T, rec *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	var body baseError
	_ = json.Unmarshal(rec.Body.Bytes(), &body)
	if rec.Code != status || body.Error != code {
		t.Fatalf("POST /base = %d %s, want %d %s", rec.Code, rec.Body.String(), status, code)
	}
}

func TestAPlainHTTPRemoteIsRefusedUnlessTheServerAllowsHTTP(t *testing.T) {
	f := newBaseFixture(t)
	remote := WithGit(GitOptions{Remote: func(string) string { return "http://127.0.0.1:1/test-decomp.git" }})
	_, err := New(f.config(f.first), WithSigner(mustSigner(t)), remote)
	if err == nil || !strings.Contains(err.Error(), `scheme "http" is not allowed`) {
		t.Fatalf("an http remote without allow_http: %v; want the scheme refused", err)
	}
	cfg := f.config(f.first)
	cfg.AllowHTTP = true
	cfg.StateDir = t.TempDir()
	_, err = New(cfg, WithSigner(mustSigner(t)), remote)
	if err == nil || strings.Contains(err.Error(), "is not allowed") {
		t.Fatalf("an http remote with allow_http: %v; want the clone to try it (and fail to connect)", err)
	}
}

func TestTheBaseStartsAsTheConfigsAndIsServedFromTheState(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	requireBase(t, srv, f.hash, f.first)
	raw, err := os.ReadFile(filepath.Join(f.state, "bases.json"))
	if err != nil || !strings.Contains(string(raw), f.first) {
		t.Fatalf("bases.json = %q, %v: the first base is not persisted", raw, err)
	}
	if events := baseEvents(srv); len(events) != 0 {
		t.Fatalf("starting from the config's base wrote base events: %v", events)
	}
	lists, ok := srv.BaseLists("test-project", f.hash)
	if !ok || !strings.Contains(string(lists.Functions), "fn_a") || !strings.Contains(string(lists.Open), "fn_b") {
		t.Fatalf("BaseLists = %+v, %v", lists, ok)
	}
}

func TestTheListsAreReadFromTheCommitAndNotFromTheHostFolder(t *testing.T) {
	f := newBaseFixture(t)
	// The host copy's folder loses its lists: only the config file stays, as on a coordinator that keeps no checkout.
	for _, name := range []string{"functions.toml", "open.toml"} {
		if err := os.Remove(filepath.Join(f.root, ".reddington", name)); err != nil {
			t.Fatal(err)
		}
	}
	srv := f.mustStart(t, f.first)
	if lists, ok := srv.BaseLists("test-project", f.hash); !ok || !strings.Contains(string(lists.Functions), "fn_a") {
		t.Fatalf("BaseLists = %+v, %v: the lists did not come from the commit", lists, ok)
	}
}

func TestAListThatDoesNotParseAtTheBaseRefusesTheProject(t *testing.T) {
	f := newBaseFixture(t)
	bad := f.landText(t, "not toml [")
	_, err := f.start(t, bad)
	if err == nil || !strings.Contains(err.Error(), "test-project") || !strings.Contains(err.Error(), "work.functions") {
		t.Fatalf("a base whose list does not parse: %v", err)
	}
}

func manifestOf(t *testing.T, srv *Server, hash string) protocol.Manifest {
	t.Helper()
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/manifest?project=test-project&hash="+hash, nil))
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("GET /manifest = %d %s", rec.Code, rec.Body.String())
	}
	var m protocol.Manifest
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

func TestTheManifestServesTheHashOfTheSymbolMapAtTheBase(t *testing.T) {
	f := newBaseFixture(t)
	symbols := "[[symbol]]\nname = \"g\"\naddress = \"0x00403000\"\n"
	if err := os.WriteFile(filepath.Join(f.root, ".reddington", "symbols.toml"), []byte(symbols), 0o600); err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(f.cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	// The config names the map and pins no digest of it: the coordinator computes the digest itself.
	named := strings.Replace(string(text), "open = \"open.toml\"", "symbols = \"symbols.toml\"\nopen = \"open.toml\"", 1)
	if named == string(text) {
		t.Fatal("the fixture config has no open list line to put the symbol map before")
	}
	if err := os.WriteFile(f.cfgPath, []byte(named), 0o600); err != nil {
		t.Fatal(err)
	}
	gitRun(t, f.root, "add", "--all")
	gitRun(t, f.root, "commit", "--quiet", "-m", "name a symbol map")
	base := gitRun(t, f.root, "rev-parse", "HEAD")
	m := manifestOf(t, f.mustStart(t, base), f.hash)
	if m.SymbolsSHA256 != sum(symbols) {
		t.Fatalf("symbols_sha256 = %q, want %s", m.SymbolsSHA256, sum(symbols))
	}
}

// Without the clone (the library default) the manifest serves the digests of the lists in the folder of config_path, so a
// client checks its lists against the coordinator in both modes.
func TestWithoutTheCloneTheManifestServesTheDigestsOfTheFolderLists(t *testing.T) {
	f := newBaseFixture(t)
	srv, err := New(f.config(f.first), WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	m := manifestOf(t, srv, f.hash)
	if m.FunctionsSHA256 != projecttest.FunctionsSHA256() || m.OpenSHA256 != projecttest.OpenSHA256() || m.SymbolsSHA256 != "" ||
		m.BaseCommit != f.first {
		t.Fatalf("manifest = %+v", m)
	}
}

func TestALandingThatLeavesTheConfigAloneAdvancesTheBaseAndTheManifestServesTheNewHash(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	before := f.functionsText(t)
	m := manifestOf(t, srv, f.hash)
	if m.FunctionsSHA256 != sum(before) || m.OpenSHA256 == "" || m.SymbolsSHA256 != "" {
		t.Fatalf("manifest hashes = %q %q %q, want the hash of the list at the base, an open hash and no symbols hash",
			m.FunctionsSHA256, m.OpenSHA256, m.SymbolsSHA256)
	}
	second := f.land(t, "fn_c") // the config is untouched: it pins no list
	if rec := f.report(t, srv, second); rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":true`) {
		t.Fatalf("POST /base = %d %s", rec.Code, rec.Body.String())
	}
	after := manifestOf(t, srv, f.hash)
	if after.BaseCommit != second || after.FunctionsSHA256 != sum(f.functionsText(t)) || after.FunctionsSHA256 == m.FunctionsSHA256 ||
		after.OpenSHA256 != m.OpenSHA256 {
		t.Fatalf("manifest after the landing = %+v", after)
	}
	// A restart serves the same hashes: they are computed from the lists at the persisted base.
	if again := manifestOf(t, f.mustStart(t, f.first), f.hash); again.BaseCommit != second || again.FunctionsSHA256 != after.FunctionsSHA256 {
		t.Fatalf("manifest after a restart = %+v", again)
	}
}

func TestALandingMovesTheBaseAndItIsKept(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	var told []string
	srv.OnBaseChange(func(project, hash string, lists projectcheck.Lists) error {
		told = append(told, project+" "+string(lists.Functions))
		return nil
	})
	second := f.land(t, "fn_c")

	rec := f.report(t, srv, second)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":true`) {
		t.Fatalf("POST /base = %d %s", rec.Code, rec.Body.String())
	}
	requireBase(t, srv, f.hash, second)
	events := baseEvents(srv)
	if len(events) != 1 || events[0].Detail != f.first+" "+second+" landing" {
		t.Fatalf("base events = %+v", events)
	}
	if len(told) != 1 || !strings.Contains(told[0], "fn_c") {
		t.Fatalf("the kit was told %v, want the lists at the new base", told)
	}
	if raw, _ := os.ReadFile(filepath.Join(f.state, "bases.json")); !strings.Contains(string(raw), second) {
		t.Fatalf("bases.json = %s", raw)
	}

	// A repeat changes nothing and says so; the kit is told again, so a failed reload can be healed by repeating.
	rec = f.report(t, srv, second)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"recorded":false`) || len(baseEvents(srv)) != 1 || len(told) != 2 {
		t.Fatalf("a repeat = %d %s, events %d, told %d", rec.Code, rec.Body.String(), len(baseEvents(srv)), len(told))
	}

	// A restart keeps it, even when the config file still names the old base.
	again := f.mustStart(t, f.first)
	requireBase(t, again, f.hash, second)
	if lists, _ := again.BaseLists("test-project", f.hash); !strings.Contains(string(lists.Functions), "fn_c") {
		t.Fatal("after the restart the lists are not the ones at the persisted base")
	}
	if len(baseEvents(again)) != 1 {
		t.Fatalf("a stale config wrote a base event: %v", baseEvents(again))
	}
}

func TestAConfigBaseAheadOfThePersistedOneWinsAndIsRecorded(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	second := f.land(t, "fn_c")
	if rec := f.report(t, srv, second); rec.Code != http.StatusOK {
		t.Fatalf("POST /base = %d %s", rec.Code, rec.Body.String())
	}
	third := f.land(t, "fn_d")
	again := f.mustStart(t, third)
	requireBase(t, again, f.hash, third)
	events := baseEvents(again)
	if len(events) != 2 || events[1].Detail != second+" "+third+" config" {
		t.Fatalf("base events = %+v, want the landing and then the move by config", events)
	}
	if raw, _ := os.ReadFile(filepath.Join(f.state, "bases.json")); !strings.Contains(string(raw), third) {
		t.Fatalf("bases.json = %s", raw)
	}
}

func TestABaseAndAPersistedBaseInDifferentLinesOfHistoryStopTheStart(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	gitRun(t, f.root, "checkout", "--quiet", "-b", "side")
	side := f.land(t, "fn_side")
	gitRun(t, f.root, "checkout", "--quiet", "main")
	second := f.land(t, "fn_c")
	if rec := f.report(t, srv, second); rec.Code != http.StatusOK {
		t.Fatalf("POST /base = %d %s", rec.Code, rec.Body.String())
	}
	if _, err := f.start(t, side); err == nil || !strings.Contains(err.Error(), "not in one line of history") {
		t.Fatalf("a diverged pair: %v", err)
	}
}

func TestABaseCommitTheRepositoryDoesNotHoldStopsTheStart(t *testing.T) {
	f := newBaseFixture(t)
	if _, err := f.start(t, strings.Repeat("e", 40)); err == nil || !strings.Contains(err.Error(), "not in the project's repository") {
		t.Fatalf("an unknown base: %v", err)
	}
	if _, err := f.start(t, f.first[:12]); err == nil || !strings.Contains(err.Error(), "40-digit") {
		t.Fatalf("an abbreviated base: %v", err)
	}
}

func TestABaseReportIsRefusedAndChangesNothingWhenItBreaksARule(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	told := 0
	srv.OnBaseChange(func(string, string, projectcheck.Lists) error { told++; return nil })
	events := len(srv.LedgerEvents(""))

	gitRun(t, f.root, "checkout", "--quiet", "-b", "feature")
	onFeature := f.land(t, "fn_feature")
	gitRun(t, f.root, "checkout", "--quiet", "main")
	second := f.land(t, "fn_c")
	if rec := f.report(t, srv, second); rec.Code != http.StatusOK {
		t.Fatalf("POST /base = %d %s", rec.Code, rec.Body.String())
	}
	events++
	before, _ := os.ReadFile(filepath.Join(f.state, "bases.json"))
	told = 0
	badList := f.landText(t, "not toml [")

	cases := []struct {
		name   string
		commit string
		status int
		code   string
	}{
		{"a commit only on a feature branch", onFeature, http.StatusConflict, "not_on_default_branch"},
		{"a commit the repository does not hold", strings.Repeat("e", 40), http.StatusUnprocessableEntity, "unknown_commit"},
		{"the base before the current one", f.first, http.StatusConflict, "not_a_descendant"},
		{"a commit whose function list does not parse", badList, http.StatusUnprocessableEntity, "lists_invalid"},
	}
	for _, tc := range cases {
		rec := f.report(t, srv, tc.commit)
		requireCode(t, rec, tc.status, tc.code)
		if tc.code == "lists_invalid" && !strings.Contains(rec.Body.String(), "work.functions") {
			t.Errorf("%s: the reply gives no reason: %s", tc.name, rec.Body.String())
		}
	}
	requireBase(t, srv, f.hash, second)
	after, _ := os.ReadFile(filepath.Join(f.state, "bases.json"))
	if string(after) != string(before) || len(srv.LedgerEvents("")) != events || told != 0 {
		t.Fatalf("a refused report changed something: bases.json same %v, ledger %d (want %d), kit told %d times",
			string(after) == string(before), len(srv.LedgerEvents("")), events, told)
	}
}

func TestABaseReportNeedsTheVerifiersSignature(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	second := f.land(t, "fn_c")
	_, stranger, _ := ed25519.GenerateKey(rand.Reader)
	claim := protocol.BaseClaim{Project: "test-project", Hash: f.hash, Commit: second}

	requireCode(t, f.send(t, srv, f.signed(claim, stranger)), http.StatusUnauthorized, "bad_signature")
	forged := f.signed(claim, f.verifier)
	forged.Claim.Commit = f.first // the signature covers the other commit
	requireCode(t, f.send(t, srv, forged), http.StatusUnauthorized, "bad_signature")
	unsigned := BaseRequest{Claim: claim}
	requireCode(t, f.send(t, srv, unsigned), http.StatusUnauthorized, "bad_signature")
	requireCode(t, f.send(t, srv, f.signed(protocol.BaseClaim{Project: "nobody", Hash: f.hash, Commit: second}, f.verifier)),
		http.StatusNotFound, "unregistered_project")
	requireCode(t, f.send(t, srv, f.signed(protocol.BaseClaim{Project: "test-project", Hash: f.hash, Commit: "main"}, f.verifier)),
		http.StatusBadRequest, "bad_commit")
	requireCode(t, f.send(t, srv, f.signed(protocol.BaseClaim{Project: "test-project", Hash: f.hash}, f.verifier)),
		http.StatusBadRequest, "missing_parameters")
	requireBase(t, srv, f.hash, f.first)
}

func TestAProjectWithoutAVerifierKeyCannotMoveItsBase(t *testing.T) {
	f := newBaseFixture(t)
	cfg := f.config(f.first)
	cfg.Projects[0].VerifierPublicKey = ""
	srv, err := New(cfg, WithSigner(mustSigner(t)), f.git())
	if err != nil {
		t.Fatal(err)
	}
	second := f.land(t, "fn_c")
	requireCode(t, f.report(t, srv, second), http.StatusForbidden, "no_verifier")
}

func TestWithoutGitTheBaseIsTheConfigsAndTheEndpointIsNotImplemented(t *testing.T) {
	f := newBaseFixture(t)
	srv, err := New(f.config(f.first), WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	requireBase(t, srv, f.hash, f.first)
	if _, ok := srv.BaseLists("test-project", f.hash); ok {
		t.Fatal("a server without git offers lists")
	}
	requireCode(t, f.report(t, srv, f.land(t, "fn_c")), http.StatusNotImplemented, "base_unmanaged")
	if _, err := os.Stat(filepath.Join(f.state, "bases.json")); err == nil {
		t.Fatal("a server without git wrote bases.json")
	}
}

func TestAFailedPersistRestoresTheBase(t *testing.T) {
	f := newBaseFixture(t)
	srv := f.mustStart(t, f.first)
	second := f.land(t, "fn_c")
	// A directory where the ledger file goes makes the ledger write fail after the base file was written.
	if err := os.Remove(filepath.Join(f.state, "ledger.jsonl")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(f.state, "ledger.jsonl"), 0o700); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(f.state, "bases.json"))
	events := len(srv.LedgerEvents(""))
	requireCode(t, f.report(t, srv, second), http.StatusInternalServerError, "persist_error")
	requireBase(t, srv, f.hash, f.first)
	if after, _ := os.ReadFile(filepath.Join(f.state, "bases.json")); string(after) != string(before) {
		t.Fatalf("bases.json changed: %s", after)
	}
	if len(srv.LedgerEvents("")) != events {
		t.Fatal("the failed write left its event in memory")
	}
}
