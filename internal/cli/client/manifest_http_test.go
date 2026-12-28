package client

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"reddington/internal/protocol"
)

// realManifestServer mimics internal/server's GET /manifest exactly: the query
// parameters are project/hash and the public key lives inside the signed
// payload, not as a top-level envelope field.
func realManifestServer(t *testing.T, pub ed25519.PublicKey, priv ed25519.PrivateKey, project, hash string) *httptest.Server {
	t.Helper()
	payload := []byte(fmt.Sprintf(`{"project_id":%q,"config_hash":%q,"hash_version":2,"asset_manifest_url":"https://assets.example/assets.json","server_public_key":%q}`,
		project, hash, base64.StdEncoding.EncodeToString(pub)))
	env, err := protocol.SignEnvelope(priv, payload)
	if err != nil {
		t.Fatal(err)
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/manifest" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("project") != project || r.URL.Query().Get("hash") != hash {
			http.Error(w, `{"error":"missing_parameters"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(env)
	}))
}

func TestHTTPManifestFetcherTalksToRealServer(t *testing.T) {
	project, hash := "body-harvest", strings.Repeat("a", 64)
	priv := testSigningKey(testPinnedSigningSeedByte)
	pub := priv.Public().(ed25519.PublicKey)
	ts := realManifestServer(t, pub, priv, project, hash)
	defer ts.Close()

	env, err := (HTTPManifestFetcher{}).FetchManifest(context.Background(), ts.URL, project, hash)
	if err != nil {
		t.Fatalf("FetchManifest: %v", err)
	}
	if string(env.PublicKey) != string(pub) {
		t.Fatalf("public key not recovered from signed payload")
	}
	view, err := verifyManifest(env, project, hash, testPinnedPublicKeyB64)
	if err != nil {
		t.Fatalf("verifyManifest: %v", err)
	}
	if view.AssetManifestURL != "https://assets.example/assets.json" {
		t.Fatalf("view = %+v", view)
	}
}
