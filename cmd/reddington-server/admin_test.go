package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/server"
)

// adminRig is a running server with an admin listener, a config file naming its state dir, and one waiting request.
type adminRig struct {
	srv        *server.Server
	configPath string
	public     http.Handler
	code       string
	pollToken  string
	pub        ed25519.PublicKey
}

func newAdminRig(t *testing.T) *adminRig {
	t.Helper()
	dir := t.TempDir()
	ppub, _, _ := ed25519.GenerateKey(rand.Reader)
	cfg := server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: dir,
		Projects: []server.ProjectConfig{{
			ProjectID: "p", ConfigHash: strings.Repeat("a", 64), HashVersion: 2, Repo: "https://example.com/p", BaseCommit: strings.Repeat("b", 40),
			PublicKey: base64.StdEncoding.EncodeToString(ppub),
		}},
	}
	srv, err := server.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	stop, err := srv.ServeAdmin()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stop)
	configPath := filepath.Join(t.TempDir(), "server.json")
	if err := server.SaveConfig(configPath, cfg); err != nil {
		t.Fatal(err)
	}
	r := &adminRig{srv: srv, configPath: configPath, public: srv.Handler()}
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	r.pub = pub
	body, _ := json.Marshal(map[string]string{"project": "p", "label": "ada's laptop", "public_key": base64.StdEncoding.EncodeToString(pub)})
	req := httptest.NewRequest("POST", "/connect", bytes.NewReader(body))
	req.RemoteAddr = "203.0.113.7:1"
	rec := httptest.NewRecorder()
	r.public.ServeHTTP(rec, req)
	var reply server.ConnectResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &reply); err != nil || reply.Code == "" {
		t.Fatalf("connect: %d %s", rec.Code, rec.Body.String())
	}
	r.code, r.pollToken = reply.Code, reply.PollToken
	return r
}

func (r *adminRig) run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := runAdmin(append(args, "--config", r.configPath), strings.NewReader(stdin), &out, &errw)
	return code, out.String(), errw.String()
}

func (r *adminRig) pollStatus(t *testing.T) int {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"poll_token": r.pollToken})
	req := httptest.NewRequest("POST", "/connect/poll", bytes.NewReader(body))
	rec := httptest.NewRecorder()
	r.public.ServeHTTP(rec, req)
	return rec.Code
}

func TestConnectionsListsWhatTheOperatorMustSee(t *testing.T) {
	r := newAdminRig(t)
	code, out, errw := r.run(t, "", "connections")
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errw)
	}
	for _, want := range []string{r.code, "p", "ada's laptop", fingerprintOf(r.pub)} {
		if !strings.Contains(out, want) {
			t.Errorf("the list lacks %q:\n%s", want, out)
		}
	}
}

func fingerprintOf(pub ed25519.PublicKey) string { return server.Fingerprint(pub) }

func TestApproveShowsTheDetailsAndNeedsTheWordYes(t *testing.T) {
	r := newAdminRig(t)
	for _, answer := range []string{"", "\n", "no\n", "y\n", "YES please\n", "yess\n"} {
		code, out, _ := r.run(t, answer, "approve", r.code)
		if code == 0 {
			t.Errorf("answer %q approved", answer)
		}
		for _, want := range []string{"p", "ada's laptop", fingerprintOf(r.pub)} {
			if !strings.Contains(out, want) {
				t.Errorf("answer %q: the prompt lacks %q:\n%s", answer, want, out)
			}
		}
		if status := r.pollStatus(t); status != http.StatusAccepted {
			t.Fatalf("answer %q changed the state: poll %d", answer, status)
		}
	}
	code, out, errw := r.run(t, "yes\n", "approve", r.code)
	if code != 0 || !strings.Contains(out, "p-") {
		t.Fatalf("approve: %d\n%s\n%s", code, out, errw)
	}
	if status := r.pollStatus(t); status != http.StatusOK {
		t.Fatalf("poll after approve: %d", status)
	}
}

func TestApproveHasNoSwitchThatSkipsTheQuestion(t *testing.T) {
	r := newAdminRig(t)
	for _, flag := range []string{"--yes", "-y", "--force", "--assume-yes"} {
		if code, _, _ := r.run(t, "", "approve", flag, r.code); code == 0 {
			t.Errorf("%s approved without an answer", flag)
		}
	}
	if status := r.pollStatus(t); status != http.StatusAccepted {
		t.Fatalf("poll %d", status)
	}
}

func TestDenyThenRevoke(t *testing.T) {
	r := newAdminRig(t)
	if code, _, errw := r.run(t, "", "deny", r.code); code != 0 {
		t.Fatalf("deny: %s", errw)
	}
	if status := r.pollStatus(t); status != http.StatusForbidden {
		t.Fatalf("poll after deny: %d", status)
	}
	if code, _, _ := r.run(t, "", "deny", "NOSUCHCD"); code == 0 {
		t.Fatal("denied an unknown code")
	}
	id := server.ContributorID("p", r.pub)
	if code, _, _ := r.run(t, "", "revoke", id); code == 0 {
		t.Fatal("revoked a contributor that was never connected")
	}
}

func TestRevokeStopsAConnectedContributor(t *testing.T) {
	r := newAdminRig(t)
	if code, _, errw := r.run(t, "yes\n", "approve", r.code); code != 0 {
		t.Fatalf("approve: %s", errw)
	}
	id := server.ContributorID("p", r.pub)
	code, out, _ := r.run(t, "", "contributors")
	if code != 0 || !strings.Contains(out, id) {
		t.Fatalf("contributors: %d\n%s", code, out)
	}
	if code, _, errw := r.run(t, "", "revoke", id); code != 0 {
		t.Fatalf("revoke: %s", errw)
	}
	_, out, _ = r.run(t, "", "contributors")
	if !strings.Contains(out, "revoked") {
		t.Fatalf("the list does not show the revocation:\n%s", out)
	}
}

func TestTheAdminCommandsFailPlainlyWithNoServer(t *testing.T) {
	cfg := server.Config{ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir()}
	path := filepath.Join(t.TempDir(), "server.json")
	if err := server.SaveConfig(path, cfg); err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	if code := runAdmin([]string{"connections", "--config", path}, strings.NewReader(""), &out, &errw); code == 0 ||
		!strings.Contains(errw.String(), "running") {
		t.Fatalf("exit %d, stderr %q", code, errw.String())
	}
	if code := runAdmin([]string{"frobnicate"}, strings.NewReader(""), &out, &errw); code != 2 {
		t.Fatalf("an unknown command exited %d", code)
	}
}

func TestLabelsAreShownAsPrintableASCIIOnly(t *testing.T) {
	cases := map[string]string{
		"plain":           "ada's laptop",
		"bidi override":   "ada\u202e)ptop",
		"separator":       "ada\u2028x",
		"zero width":      "ad\u200ba",
		"cyrillic look-a": "\u0430da",
		"control":         "a\x1b[31mb",
		"emoji":           "ada \U0001F600",
	}
	for name, label := range cases {
		got := displayText(label)
		for _, r := range got {
			if r < 0x20 || r > 0x7e {
				t.Errorf("%s: %q still holds %U", name, got, r)
			}
		}
	}
	if displayText("ada's laptop") != "ada's laptop" {
		t.Error("a plain label was altered")
	}
}

func TestAnOldLabelWithHiddenCharactersIsNeverPrintedRaw(t *testing.T) {
	// A contributors.json written before labels were restricted can hold anything.
	dir := t.TempDir()
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	id := server.ContributorID("p", pub)
	file := map[string]any{"contributors": []map[string]any{{
		"id": id, "project": "p", "label": "ada\u202e)ptop", "public_key": base64.StdEncoding.EncodeToString(pub),
		"fingerprint": server.Fingerprint(pub), "created_unix": 1,
	}}}
	raw, _ := json.Marshal(file)
	if err := os.WriteFile(filepath.Join(dir, "contributors.json"), raw, 0o600); err != nil {
		t.Fatal(err)
	}
	ppub, _, _ := ed25519.GenerateKey(rand.Reader)
	srv, err := server.New(server.Config{
		ListenAddress: server.DefaultListenAddr, StateDir: dir,
		Projects: []server.ProjectConfig{{
			ProjectID: "p", ConfigHash: strings.Repeat("a", 64), HashVersion: 2, Repo: "https://example.com/p", BaseCommit: strings.Repeat("b", 40),
			PublicKey: base64.StdEncoding.EncodeToString(ppub),
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	stop, err := srv.ServeAdmin()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	configPath := filepath.Join(t.TempDir(), "server.json")
	if err := server.SaveConfig(configPath, server.Config{StateDir: dir, ListenAddress: server.DefaultListenAddr}); err != nil {
		t.Fatal(err)
	}
	var out, errw bytes.Buffer
	if code := runAdmin([]string{"contributors", "--config", configPath}, strings.NewReader(""), &out, &errw); code != 0 {
		t.Fatalf("exit %d: %s", code, errw.String())
	}
	if strings.ContainsRune(out.String(), '\u202e') || !strings.Contains(out.String(), id) {
		t.Fatalf("the list printed a hidden character or lost the id:\n%q", out.String())
	}
}

func TestTheApprovalPromptNeverShowsAHiddenCharacter(t *testing.T) {
	got := approvalPrompt(server.PendingView{Code: "ABCD2345", Project: "p\u202e", Label: "\u0430da\u2028", Fingerprint: "aa:bb"})
	for _, r := range got {
		if r != '\n' && (r < 0x20 || r > 0x7e) {
			t.Fatalf("the prompt holds %U: %q", r, got)
		}
	}
	for _, want := range []string{"ABCD2345", "aa:bb", "?da?"} {
		if !strings.Contains(got, want) {
			t.Errorf("the prompt lacks %q: %q", want, got)
		}
	}
}
