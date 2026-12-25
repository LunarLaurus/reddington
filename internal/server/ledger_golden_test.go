package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"reddington/internal/protocol"
)

// romLedgerGolden is the ledger a ROM project writes for one lease and one result of two rows (one a claimed match). It was
// captured from the server before the match event existed; a ROM project's ledger must stay byte-identical. Since config
// hash version 2 every row also carries "hash_version":2 and nothing else changed.
const romLedgerGolden = "{\"compiler_id\":\"\",\"config_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"contributor_id\":\"\",\"detail\":\"\",\"hash_version\":2,\"job_key\":\"\",\"kind\":\"register\",\"project_id\":\"rom-project\",\"ts_unix\":1767323045}\n" +
	"{\"compiler_id\":\"\",\"config_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"contributor_id\":\"alice\",\"detail\":\"0\",\"generator\":\"permute\",\"hash_version\":2,\"job_key\":\"308f12a894890a68dcd9084784ed4067d4677e94bbf23c0ed6a847e22674aa49\",\"kind\":\"lease\",\"project_id\":\"rom-project\",\"ts_unix\":1767323045}\n" +
	"{\"compiler_id\":\"\",\"config_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"contributor_id\":\"alice\",\"detail\":\"k1\",\"generator\":\"permute\",\"hash_version\":2,\"job_key\":\"308f12a894890a68dcd9084784ed4067d4677e94bbf23c0ed6a847e22674aa49\",\"kind\":\"result\",\"project_id\":\"rom-project\",\"ts_unix\":1767323045}\n" +
	"{\"compiler_id\":\"\",\"config_hash\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"contributor_id\":\"alice\",\"detail\":\"k2\",\"generator\":\"permute\",\"hash_version\":2,\"job_key\":\"308f12a894890a68dcd9084784ed4067d4677e94bbf23c0ed6a847e22674aa49\",\"kind\":\"result\",\"project_id\":\"rom-project\",\"ts_unix\":1767323045}\n"

func TestARomProjectsLedgerIsByteIdentical(t *testing.T) {
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	dir := t.TempDir()
	srv, err := New(Config{ListenAddress: DefaultListenAddr, StateDir: dir, LeaseTTLSeconds: 60},
		WithSigner(mustSigner(t)), WithClock(func() time.Time { return fixed }))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{srv: srv, signer: srv.signer, projectID: "rom-project", configHash: strings.Repeat("a", 64)}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.contributorPub, f.contributorPriv = pub, priv
	if err := srv.Register(f.projectID, f.configHash, "https://github.com/example/rom", strings.Repeat("b", 40), f.contributorPub); err != nil {
		t.Fatal(err)
	}
	sl := f.claim(t, f.projectID, f.configHash, "permute", "alice", 4)
	rows := []protocol.ResultRow{{Name: "a", Key: "k1", Outcome: "scored", Score: 3}, {Name: "b", Key: "k2", Outcome: "match"}}
	if rec := f.post(t, "/result", f.result(t, sl, rows)); rec.Code != http.StatusOK {
		t.Fatalf("POST /result = %d %s", rec.Code, rec.Body.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != romLedgerGolden {
		t.Fatalf("the ROM ledger changed:\n got %q\nwant %q", got, romLedgerGolden)
	}
}
