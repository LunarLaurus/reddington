package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

// A ledger row written before the hash version existed has none. It is read as version 1 and written back with the same
// bytes, whatever the server appends after it.
func TestAVersion1LedgerRowIsReadAndNeverRewritten(t *testing.T) {
	dir := t.TempDir()
	oldRow := `{"compiler_id":"","config_hash":"` + strings.Repeat("9", 64) + `","contributor_id":"alice","detail":"k1",` +
		`"generator":"permute","job_key":"jk","kind":"result","project_id":"old-project","ts_unix":1767323045}`
	if err := os.WriteFile(filepath.Join(dir, "ledger.jsonl"), []byte(oldRow+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: dir, LeaseTTLSeconds: 60}, WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	events := srv.LedgerEvents("old-project")
	if len(events) != 1 || events[0].HashVersion != 0 || protocol.LedgerHashVersion(events[0]) != 1 {
		t.Fatalf("events = %+v", events)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Register("new-project", strings.Repeat("a", 64), "https://example.com/n", strings.Repeat("b", 40), pub); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(lines) != 2 || lines[0] != oldRow {
		t.Fatalf("the old row was rewritten:\n%s", got)
	}
	if !strings.Contains(lines[1], `"hash_version":2`) {
		t.Fatalf("the new row does not carry the version: %s", lines[1])
	}
	if v := protocol.LedgerHashVersion(srv.LedgerEvents("new-project")[0]); v != 2 {
		t.Fatalf("new row version = %d", v)
	}
}

func TestARegistrationOfAnotherHashVersionIsRefused(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: t.TempDir(), LeaseTTLSeconds: 60}, WithSigner(mustSigner(t)))
	if err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{0, 1, 3} {
		err := srv.RegisterFull(Registration{
			ProjectID: "p", ConfigHash: strings.Repeat("a", 64), HashVersion: version, Repo: "https://example.com/p",
			BaseCommit: strings.Repeat("b", 40), PublicKey: pub,
		})
		if err == nil || !strings.Contains(err.Error(), "register the project again") {
			t.Errorf("version %d: error = %v", version, err)
		}
	}
	if got := srv.LedgerEvents(""); len(got) != 0 {
		t.Fatalf("a refused registration wrote %d ledger rows", len(got))
	}
}
