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
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/projectcheck"
	"reddington/internal/projectcheck/projecttest"
	"reddington/internal/protocol"
	"reddington/internal/server"
)

func gitIn(t *testing.T, dir string, args ...string) string {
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

func TestWithGitTheKitServesTheListsOfTheBaseAndFollowsItsMoves(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	root := projecttest.Write(t, "")
	gitIn(t, root, "init", "--quiet")
	gitIn(t, root, "add", "--all")
	gitIn(t, root, "commit", "--quiet", "-m", "seed")
	first := gitIn(t, root, "rev-parse", "HEAD")
	cfgPath := projectcheck.ConfigPath(root)
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	hash, _ := config.ConfigHash(cfg)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	verPub, verPriv, _ := ed25519.GenerateKey(rand.Reader)
	// The host folder keeps no lists: the kit must get them from the commit.
	for _, name := range []string{"functions.toml", "open.toml"} {
		if err := os.Rename(filepath.Join(root, ".reddington", name), filepath.Join(t.TempDir(), name)); err != nil {
			t.Fatal(err)
		}
	}
	srvCfg := server.Config{ListenAddress: server.DefaultListenAddr, StateDir: t.TempDir(), Projects: []server.ProjectConfig{{
		ProjectID: "test-project", ConfigHash: hash, HashVersion: 2, Repo: "https://github.com/example/test-decomp", BaseCommit: first,
		PublicKey: base64.StdEncoding.EncodeToString(pub), VerifierPublicKey: base64.StdEncoding.EncodeToString(verPub), ConfigPath: cfgPath,
	}}}
	srv, err := newServer(srvCfg, server.WithGit(server.GitOptions{AllowLocal: true, Remote: func(string) string { return root }}))
	if err != nil {
		t.Fatal(err)
	}
	page := fetch(srv.Handler(), "/agents.md?project=test-project")
	if page.Code != http.StatusOK || !strings.Contains(page.Body.String(), " 1 open") {
		t.Fatalf("GET /agents.md = %d, want a page with one open function: %q", page.Code, page.Body.String())
	}
	versionBefore := fetch(srv.Handler(), "/kit/version?project=test-project").Body.String()

	// A landing: the open list gains a function. The pins in the config are left as they are.
	newOpen := "[[function]]\nname = \"fn_b\"\nsource = \"src/b.cpp\"\naddress = \"0x00402000\"\ngap = 16\n" +
		"\n[[function]]\nname = \"fn_c\"\nsource = \"src/c.cpp\"\naddress = \"0x00403000\"\ngap = 16\n"
	if err := os.WriteFile(filepath.Join(root, ".reddington", "open.toml"), []byte(newOpen), 0o600); err != nil {
		t.Fatal(err)
	}
	gitIn(t, root, "add", "--", ".reddington/open.toml") // the host folder lost its other lists; the commit keeps them
	gitIn(t, root, "commit", "--quiet", "-m", "land")
	second := gitIn(t, root, "rev-parse", "HEAD")

	claim := protocol.BaseClaim{Project: "test-project", Hash: hash, Commit: second}
	payload, _ := protocol.CanonicalJSON(claim)
	body, _ := json.Marshal(server.BaseRequest{Claim: claim, Signature: ed25519.Sign(verPriv, payload)})
	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/base", bytes.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /base = %d %s", rec.Code, rec.Body.String())
	}
	page = fetch(srv.Handler(), "/agents.md?project=test-project")
	if !strings.Contains(page.Body.String(), " 2 open") {
		t.Fatalf("after the base moved the kit still serves the old lists: %q", page.Body.String())
	}
	if after := fetch(srv.Handler(), "/kit/version?project=test-project").Body.String(); after == versionBefore {
		t.Fatalf("the kit version did not change: %s", after)
	}
}
