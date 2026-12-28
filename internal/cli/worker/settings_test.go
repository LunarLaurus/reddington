package worker

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/platform"
	"reddington/internal/prbot"
)

func envMap(pairs ...string) func(string) string {
	m := map[string]string{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m[pairs[i]] = pairs[i+1]
	}
	return func(name string) string { return m[name] }
}

func TestOptionsComeFromTheEnvironmentAndTheFlagWins(t *testing.T) {
	env := envMap("REDDINGTON_CONTRIBUTOR_NAME", "Env Name", "REDDINGTON_CONTRIBUTOR_EMAIL", "env@example.org",
		"REDDINGTON_PR_REPO", "owner/repo", "REDDINGTON_PR_USER_AGENT", "my-bot", "REDDINGTON_HTTP_TIMEOUT", "5s")
	opts, err := parseOptionsEnv([]string{"--contributor-name", "Flag Name"}, io.Discard, env)
	if err != nil {
		t.Fatal(err)
	}
	if opts.ContributorName != "Flag Name" || opts.ContributorEmail != "env@example.org" || opts.Repo != "owner/repo" ||
		opts.PRUserAgent != "my-bot" || opts.HTTPTimeout.Seconds() != 5 {
		t.Fatalf("got %+v", opts)
	}
	opts, err = parseOptionsEnv(nil, io.Discard, envMap())
	if err != nil || opts.Title != "Reddington: verified match" || opts.PRKeyringService != "reddington" ||
		opts.PRKeyringUser != "pr-token" || opts.PRUserAgent != "reddington-prbot" || opts.HTTPTimeout.Seconds() != 30 {
		t.Fatalf("defaults changed: %+v, %v", opts, err)
	}
}

func TestAnOptInIsNeverSwitchedOnByTheEnvironment(t *testing.T) {
	env := envMap("REDDINGTON_REAL_PR", "true", "REDDINGTON_PROCESS", "true")
	opts, err := parseOptionsEnv(nil, io.Discard, env)
	if err != nil || opts.RealPR || opts.Process {
		t.Fatalf("--real-pr and --process are flag-only: %+v, %v", opts, err)
	}
}

func TestTokenStoreSelection(t *testing.T) {
	a := &app{Env: envMap("BOT_TOKEN", "tok-1"), Keyring: platform.NewFakeKeyring()}
	if _, err := a.tokenStore(options{}); err == nil {
		t.Fatal("with no source named there must be no token store, and the OS keyring is not the default")
	}
	store, err := a.tokenStore(options{PRTokenEnv: "BOT_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get("s", "u"); err != nil || got != "tok-1" {
		t.Fatalf("env store: %q %v", got, err)
	}
	path := filepath.Join(t.TempDir(), "token")
	if err := platform.WriteFileAtomicOwnerOnly(path, []byte("tok-2\n")); err != nil {
		t.Fatal(err)
	}
	store, err = a.tokenStore(options{PRTokenFile: path, PRTokenEnv: "BOT_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := store.Get("s", "u"); err != nil || got != "tok-2" {
		t.Fatalf("the file must win over the variable: %q %v", got, err)
	}
	if store, err = a.tokenStore(options{PRUseKeyring: true}); err != nil || store != a.Keyring {
		t.Fatalf("the keyring is used only when asked for: %v %v", store, err)
	}
}

func TestRealPRUsesTheTokenFromTheEnvironmentAndTheConfiguredAgent(t *testing.T) {
	var auth, agent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, agent = r.Header.Get("Authorization"), r.Header.Get("User-Agent")
		_ = json.NewEncoder(w).Encode(map[string]any{"html_url": "http://example.org/pr/1", "number": 1})
	}))
	defer srv.Close()
	a := &app{Env: envMap("BOT_TOKEN", "tok-xyz")}
	creator, err := a.prCreator(options{RealPR: true, PRAPIURL: srv.URL, PRTokenEnv: "BOT_TOKEN", PRUserAgent: "my-bot",
		PRKeyringService: "reddington", PRKeyringUser: "pr-token"}, "p")
	if err != nil {
		t.Fatal(err)
	}
	res, err := creator.Create(context.Background(), prbot.CreateOptions{Repo: "o/r", Base: "main", Head: "h", Title: "t", Body: "b"})
	if err != nil || res.Number != 1 {
		t.Fatalf("%+v, %v", res, err)
	}
	if auth != "Bearer tok-xyz" || agent != "my-bot" {
		t.Fatalf("auth %q agent %q", auth, agent)
	}
}

func TestAMissingTokenErrorNeverNamesAValue(t *testing.T) {
	a := &app{Env: envMap()}
	_, err := a.prCreator(options{RealPR: true, PRAPIURL: "https://api.example.org", PRTokenEnv: "BOT_TOKEN"}, "p")
	if err == nil || !strings.Contains(err.Error(), "BOT_TOKEN") {
		t.Fatalf("the error must name the variable: %v", err)
	}
}

func TestASubmissionKeyFromTheEnvironmentIsNotAnExplicitKey(t *testing.T) {
	env := envMap("REDDINGTON_SUBMISSION_KEY", "c2VlZA==")
	opts, err := parseOptionsEnv(nil, io.Discard, env)
	if err != nil || opts.SubmissionKey != "" {
		t.Fatalf("the variable must reach the key source chain, not the explicit key: %q, %v", opts.SubmissionKey, err)
	}
	opts, err = parseOptionsEnv([]string{"--submission-key", "flagseed"}, io.Discard, env)
	if err != nil || opts.SubmissionKey != "flagseed" {
		t.Fatalf("the flag is explicit: %q, %v", opts.SubmissionKey, err)
	}
}

func TestTheOSKeyringIsNeverUsedUnlessOptedIn(t *testing.T) {
	if withOptIn(nil, false) != nil {
		t.Fatal("no opt-in and no injected keyring must mean no keyring")
	}
	if _, ok := withOptIn(nil, true).(platform.OSKeyring); !ok {
		t.Fatal("--use-keyring must select the OS keyring")
	}
	fake := platform.NewFakeKeyring()
	if withOptIn(fake, false) != fake {
		t.Fatal("an injected keyring is used as given")
	}
	opts, err := parseOptionsEnv(nil, io.Discard, envMap())
	if err != nil || opts.UseKeyring {
		t.Fatalf("the keyring is off by default: %+v, %v", opts, err)
	}
	opts, err = parseOptionsEnv(nil, io.Discard, envMap("REDDINGTON_USE_KEYRING", "true"))
	if err != nil || !opts.UseKeyring {
		t.Fatalf("REDDINGTON_USE_KEYRING must opt in: %+v, %v", opts, err)
	}
}
