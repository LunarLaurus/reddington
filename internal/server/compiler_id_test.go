package server

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

func TestManifestAndLedgerCarryCompilerID(t *testing.T) {
	signer, err := GenerateSigner()
	if err != nil {
		t.Fatalf("GenerateSigner: %v", err)
	}
	srv, err := New(Config{
		ListenAddress:   DefaultListenAddr,
		StateDir:        t.TempDir(),
		LeaseTTLSeconds: 60,
	}, WithSigner(signer))
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	hash := strings.Repeat("a", 64)
	reg := Registration{
		ProjectID:         "project-c",
		ConfigHash:        hash,
		HashVersion:       2,
		Repo:              "https://github.com/example/c",
		BaseCommit:        strings.Repeat("b", 40),
		PublicKey:         pub,
		ShardCount:        4,
		GeneratorVersions: map[string]string{},
		CompilerID:        "ido5.3-recomp",
	}
	if err := srv.RegisterFull(reg); err != nil {
		t.Fatalf("RegisterFull: %v", err)
	}

	rec := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
		"/manifest?project=project-c&hash="+hash, nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET manifest status = %d, want 200", rec.Code)
	}
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode envelope: %v", err)
	}
	var m protocol.Manifest
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatalf("decode manifest: %v", err)
	}
	if m.CompilerID != "ido5.3-recomp" {
		t.Fatalf("manifest CompilerID = %q, want ido5.3-recomp", m.CompilerID)
	}

	srv.appendEventLocked("lease", reg, "job-c", "permute", "contributor", "detail")
	ev := srv.events[len(srv.events)-1]
	if ev.CompilerID != "ido5.3-recomp" {
		t.Fatalf("ledger CompilerID = %q, want ido5.3-recomp", ev.CompilerID)
	}
}
