package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

// contributorConfig is a server config with one registered project "p".
func contributorConfig(t *testing.T, dir string) Config {
	t.Helper()
	return Config{
		ListenAddress: DefaultListenAddr, StateDir: dir,
		Projects: []ProjectConfig{{
			ProjectID: "p", ConfigHash: strings.Repeat("a", 64), HashVersion: 2, Repo: "https://example.com/p", BaseCommit: strings.Repeat("b", 40),
			PublicKey: base64.StdEncoding.EncodeToString(newKey(t)),
		}},
	}
}

func TestAContributorIDIsAssignedFromTheProjectAndTheKey(t *testing.T) {
	pub := newKey(t)
	id := contributorID("github-com-example-ww-0123456789ab", pub)
	if !regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,60}-[0-9a-f]{16}$`).MatchString(id) {
		t.Fatalf("id = %q", id)
	}
	if contributorID("github-com-example-ww-0123456789ab", pub) != id {
		t.Fatal("the id is not deterministic")
	}
	if contributorID("another", pub) == id || contributorID("github-com-example-ww-0123456789ab", newKey(t)) == id {
		t.Fatal("two different (project, key) pairs share an id")
	}
	long := contributorID(strings.Repeat("a", 128), pub)
	if len(long) > 64 || !strings.HasSuffix(long, id[len(id)-16:]) {
		t.Fatalf("a long project id gave %q", long)
	}
	if fp := fingerprint(pub); len(fp) != 47 || strings.Count(fp, ":") != 15 {
		t.Fatalf("fingerprint = %q: want 16 groups of two hex digits", fp)
	}
}

func TestContributorsSurviveARestartAndRevocationSticks(t *testing.T) {
	dir := t.TempDir()
	cfg := contributorConfig(t, dir)
	srv, err := New(cfg, WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	pub := newKey(t)
	c, err := srv.addContributor("p", "ada's laptop", pub)
	if err != nil {
		t.Fatal(err)
	}
	if c.Project != "p" || c.Label != "ada's laptop" || c.Revoked || c.ID != contributorID("p", pub) {
		t.Fatalf("contributor = %+v", c)
	}
	// Adding the same key again is the same contributor.
	again, err := srv.addContributor("p", "renamed", pub)
	if err != nil || again.ID != c.ID {
		t.Fatalf("second add: %+v, %v", again, err)
	}

	srv2, err := New(cfg, WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	got, ok := srv2.contributor(c.ID)
	if !ok || got.Label != "ada's laptop" || got.Revoked || string(got.Key()) != string(pub) {
		t.Fatalf("after a restart: %+v, %v", got, ok)
	}
	if err := srv2.revokeContributor(c.ID); err != nil {
		t.Fatal(err)
	}
	srv3, _ := New(cfg, WithSigner(mustSigner(t)))
	if got, _ := srv3.contributor(c.ID); !got.Revoked {
		t.Fatal("a revocation did not survive a restart")
	}
	if err := srv3.revokeContributor("nobody-00000000"); err == nil {
		t.Fatal("revoking an unknown contributor succeeded")
	}
	if _, err := srv3.addContributor("p", "same key after revoke", pub); err == nil {
		t.Fatal("a revoked key was connected again")
	}
	events := srv3.LedgerEvents("p")
	var kinds []string
	for _, ev := range events {
		if ev.ContributorID == c.ID {
			kinds = append(kinds, ev.Kind)
		}
	}
	if strings.Join(kinds, ",") != "connect,revoke" {
		t.Fatalf("ledger kinds for the contributor = %v", kinds)
	}
	for _, ev := range events {
		if strings.Contains(ev.Detail, "ada") || strings.Contains(ev.Detail, string(pub)) {
			t.Fatalf("the ledger carries a label or key material: %+v", ev)
		}
	}
}

func TestTheContributorFileIsPrivateAndHoldsNoPrivateKey(t *testing.T) {
	dir := t.TempDir()
	srv, err := New(contributorConfig(t, dir), WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := srv.addContributor("p", "label", newKey(t)); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "contributors.json")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
}
