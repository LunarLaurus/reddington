package server

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"

	"reddington/internal/platform"
	"reddington/internal/protocol"
)

func TestNo8000RangeDefaultPort(t *testing.T) {
	cfg := DefaultConfig()
	_, portStr, err := net.SplitHostPort(cfg.ListenAddress)
	if err != nil {
		t.Fatalf("default listen address %q: %v", cfg.ListenAddress, err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("port %q: %v", portStr, err)
	}
	if port >= 8000 && port <= 8999 {
		t.Fatalf("default port %d is in the forbidden 8000 range", port)
	}
	if port != DefaultPort {
		t.Fatalf("default port = %d, want %d", port, DefaultPort)
	}
}

func TestRejects8000RangeConfigPort(t *testing.T) {
	_, err := New(Config{ListenAddress: "127.0.0.1:8123", StateDir: t.TempDir()})
	if err == nil {
		t.Fatal("New accepted a port in the 8000 range")
	}
}

func TestLoadOrCreateSigner(t *testing.T) {
	path := filepath.Join(t.TempDir(), "signing.key")
	first, err := LoadOrCreateSigner(path)
	if err != nil {
		t.Fatalf("create signer: %v", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	// 0600 on the shared helper must at minimum grant owner write and no execute
	// bits. Windows does not expose group/world permission bits, so check only
	// the parts that are meaningful on every platform.
	if mode := info.Mode().Perm(); mode&0o200 == 0 || mode&0o111 != 0 {
		t.Fatalf("key file mode %v does not grant owner-only access", mode)
	}
	// Owner-only on every OS: mode 0600, or on Windows a protected DACL for the current user alone.
	if err := platform.CheckOwnerOnly(path); err != nil {
		t.Fatalf("the signing key is not owner-only: %v", err)
	}
	second, err := LoadOrCreateSigner(path)
	if err != nil {
		t.Fatalf("reload signer: %v", err)
	}
	if !bytes.Equal(first.PublicKey(), second.PublicKey()) {
		t.Fatal("reloaded signer has a different public key")
	}
	sig, err := first.Sign([]byte("payload"))
	if err != nil {
		t.Fatal(err)
	}
	if !second.Verify([]byte("payload"), sig) {
		t.Fatal("signature from first signer did not verify with reloaded signer")
	}
	if second.Verify([]byte("other"), sig) {
		t.Fatal("signature verified against tampered payload")
	}
}

func TestConfigRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "server.json")
	want := DefaultConfig()
	want.ListenAddress = "127.0.0.1:7071"
	want.Projects = []ProjectConfig{{
		ProjectID:  "project-a",
		ConfigHash: strings.Repeat("a", 64),
		Repo:       "https://example.com/a",
		BaseCommit: strings.Repeat("b", 40),
		PublicKey:  "not-validated-by-save",
	}}
	if err := SaveConfig(path, want); err != nil {
		t.Fatalf("SaveConfig: %v", err)
	}
	got, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if !reflect.DeepEqual(*got, want) {
		t.Fatalf("round trip mismatch:\n got %+v\nwant %+v", *got, want)
	}
}

func TestNewLoadsProjectsFromConfig(t *testing.T) {
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "signing.key")
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{
		ListenAddress:  DefaultListenAddr,
		SigningKeyPath: keyPath,
		StateDir:       filepath.Join(dir, "state"),
		Projects: []ProjectConfig{{
			ProjectID:   "project-a",
			ConfigHash:  strings.Repeat("a", 64),
			HashVersion: 2,
			Repo:        "https://example.com/a",
			BaseCommit:  strings.Repeat("b", 40),
			PublicKey:   base64.StdEncoding.EncodeToString(pub),
		}},
	}
	srv, err := New(cfg)
	if err != nil {
		t.Fatalf("New from config: %v", err)
	}
	if srv.registrations == nil {
		t.Fatal("registration map not initialised")
	}
	if _, ok := srv.registrations[registrationKey{"project-a", strings.Repeat("a", 64)}]; !ok {
		t.Fatal("project from config was not registered")
	}
	if _, err := os.Stat(keyPath); err != nil {
		t.Fatalf("signing key was not generated: %v", err)
	}
}

func TestCanonicalJSONSortedAndDeterministic(t *testing.T) {
	a := map[string]any{"z": 1, "a": 2, "m": map[string]any{"y": true, "b": "x"}}
	b := map[string]any{"m": map[string]any{"b": "x", "y": true}, "a": 2, "z": 1}
	ca, err := canonicalJSON(a)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := canonicalJSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(ca, cb) {
		t.Fatalf("canonical JSON differs for reordered keys:\n%s\n%s", ca, cb)
	}
	if string(ca) != `{"a":2,"m":{"b":"x","y":true},"z":1}` {
		t.Fatalf("unexpected canonical form: %s", ca)
	}
}

func TestConcurrentClaimAndSubmit(t *testing.T) {
	f := newFixture(t)
	const workers = 32
	var wg sync.WaitGroup
	errCh := make(chan string, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sl := f.claim(t, f.projectID, f.configHash, "permute", "alice-"+strconv.Itoa(i), 4)
			rows := []protocol.ResultRow{{Key: "key-" + strconv.Itoa(i), Outcome: "improved"}}
			req := f.result(t, sl, rows)
			rec := f.post(t, "/result", req)
			if rec.Code != http.StatusOK {
				errCh <- rec.Body.String()
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for msg := range errCh {
		t.Errorf("concurrent submit failed: %s", msg)
	}

	rec := f.get(t, "/metrics?project="+f.projectID)
	var env protocol.SignedEnvelope
	if err := json.Unmarshal(rec.Body.Bytes(), &env); err != nil {
		t.Fatal(err)
	}
	var m Metrics
	if err := json.Unmarshal(env.Payload, &m); err != nil {
		t.Fatal(err)
	}
	if m.TotalRows != workers {
		t.Fatalf("accepted rows = %d, want %d", m.TotalRows, workers)
	}
	if len(m.Projects) != 1 || m.Projects[0].RowsAccepted != workers {
		t.Fatalf("project metrics = %+v", m.Projects)
	}
}
