package client

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/config"
	"reddington/internal/platform"
	"reddington/internal/protocol"
)

// SignedManifest carries canonical payload bytes and their Ed25519 signature.
// Verification is delegated to the shared protocol package.
type SignedManifest struct {
	Payload   []byte
	Signature []byte
	PublicKey []byte
}

type manifestFetcher interface {
	FetchManifest(ctx context.Context, serverURL, projectID, configHash string) (SignedManifest, error)
}

type manifestView struct {
	ProjectID        string `json:"project_id"`
	ConfigHash       string `json:"config_hash"`
	HashVersion      int    `json:"hash_version"`
	AssetManifestURL string `json:"asset_manifest_url"`
}

func shaHex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// decodePublicKeyPin decodes the signing key declared by a project's config.
// An empty pin means the config does not declare one, in which case the client
// keeps its legacy first-use behaviour and trusts the key in the signed payload.
func decodePublicKeyPin(encoded string) ([]byte, error) {
	encoded = strings.TrimSpace(encoded)
	if encoded == "" {
		return nil, nil
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, fmt.Errorf("not valid base64: %w", err)
	}
	if len(raw) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("decoded to %d bytes, want %d", len(raw), ed25519.PublicKeySize)
	}
	return raw, nil
}

func verifyManifest(env SignedManifest, projectID, configHash, pinnedPublicKey string) (manifestView, error) {
	var view manifestView
	pinned, err := decodePublicKeyPin(pinnedPublicKey)
	if err != nil {
		return view, fmt.Errorf("manifest server public-key pin: %w", err)
	}
	if len(env.PublicKey) != ed25519.PublicKeySize {
		return view, fmt.Errorf("manifest has an invalid server public key")
	}
	if pinned != nil && subtle.ConstantTimeCompare(pinned, env.PublicKey) != 1 {
		return view, fmt.Errorf("manifest server public key does not match configured pin (possible key rotation): got %s, want %s",
			base64.StdEncoding.EncodeToString(env.PublicKey), base64.StdEncoding.EncodeToString(pinned))
	}
	payload, err := protocol.VerifyEnvelope(ed25519.PublicKey(env.PublicKey), protocol.SignedEnvelope{
		Payload:   env.Payload,
		Signature: env.Signature,
	})
	if err != nil {
		return view, fmt.Errorf("manifest signature is invalid: %w", err)
	}
	if err := json.Unmarshal(payload, &view); err != nil {
		return view, fmt.Errorf("decode manifest: %w", err)
	}
	if view.ProjectID != projectID {
		return view, fmt.Errorf("manifest project mismatch: got %q, want %q", view.ProjectID, projectID)
	}
	if view.ConfigHash != configHash {
		return view, fmt.Errorf("manifest config hash mismatch: stale or hostile work")
	}
	if view.HashVersion != config.HashVersion {
		return view, fmt.Errorf("manifest config hash version %d, but this client computes version %d: the project must be "+
			"registered again with the version %d hash", view.HashVersion, config.HashVersion, config.HashVersion)
	}
	if view.AssetManifestURL == "" {
		return view, fmt.Errorf("manifest has no asset manifest URL")
	}
	return view, nil
}

// HTTPManifestFetcher is the real signed-manifest source. It speaks the
// server's contract in internal/server: GET /manifest?project=&hash= returning
// a protocol.SignedEnvelope whose signed payload carries server_public_key.
type HTTPManifestFetcher struct {
	Client *http.Client
	// AllowHTTP accepts a plain http server URL on a private network.
	AllowHTTP bool
}

func (f HTTPManifestFetcher) FetchManifest(ctx context.Context, serverURL, projectID, configHash string) (SignedManifest, error) {
	base, err := normalizeServerURLWith(serverURL, f.AllowHTTP)
	if err != nil {
		return SignedManifest{}, err
	}
	endpoint := base + "/manifest?project=" + url.QueryEscape(projectID) + "&hash=" + url.QueryEscape(configHash)
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return SignedManifest{}, fmt.Errorf("build manifest request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return SignedManifest{}, fmt.Errorf("fetch manifest: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return SignedManifest{}, fmt.Errorf("fetch manifest: status %d", resp.StatusCode)
	}
	var wire protocol.SignedEnvelope
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&wire); err != nil {
		return SignedManifest{}, fmt.Errorf("decode manifest response: %w", err)
	}
	// The key is inside the signed payload, never a separate envelope field.
	var signed struct {
		ServerPublicKey string `json:"server_public_key"`
	}
	if err := json.Unmarshal(wire.Payload, &signed); err != nil {
		return SignedManifest{}, fmt.Errorf("decode signed manifest payload: %w", err)
	}
	pub, err := base64.StdEncoding.DecodeString(signed.ServerPublicKey)
	if err != nil {
		return SignedManifest{}, fmt.Errorf("decode manifest public key: %w", err)
	}
	return SignedManifest{Payload: wire.Payload, Signature: wire.Signature, PublicKey: pub}, nil
}

// repoFetcher reads a public config or asset manifest by reference. The same
// interface covers HTTPS raw URLs and local files in an offline bundle.
type repoFetcher interface {
	FetchConfig(ctx context.Context, ref string) ([]byte, error)
}

type HTTPRepoFetcher struct {
	Client *http.Client
}

func (f HTTPRepoFetcher) FetchConfig(ctx context.Context, ref string) ([]byte, error) {
	if isLocalRef(ref) {
		return os.ReadFile(ref) //nolint:gosec // G304: the path is the caller's own file
	}
	endpoint, err := rawRepoConfigURL(ref)
	if err != nil {
		return nil, err
	}
	client := f.Client
	if client == nil {
		client = http.DefaultClient
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("build repo request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch repo file: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("fetch repo file: status %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 4<<20))
}

func isLocalRef(ref string) bool {
	if strings.HasPrefix(ref, "file://") || filepath.IsAbs(ref) {
		return true
	}
	u, err := url.Parse(ref)
	return err == nil && u.Scheme == ""
}

// rawRepoConfigURL turns a repo URL into the raw config URL. GitHub repos use
// raw.githubusercontent.com; other HTTPS hosts get .reddington/config.toml
// appended to their path. Loopback HTTP is allowed for local test servers.
func rawRepoConfigURL(repo string) (string, error) {
	u, err := url.Parse(repo)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("invalid repository URL")
	}
	if u.User != nil {
		u.User = nil
	}
	if u.Scheme != "https" && !platform.IsLoopbackHost(u.Hostname()) {
		return "", fmt.Errorf("repository URL must use https")
	}
	segments := strings.Split(strings.Trim(u.Path, "/"), "/")
	if strings.EqualFold(u.Hostname(), "github.com") && len(segments) >= 2 {
		owner := segments[0]
		name := strings.TrimSuffix(segments[1], ".git")
		if owner == "" || name == "" {
			return "", fmt.Errorf("invalid GitHub repository URL")
		}
		return "https://raw.githubusercontent.com/" + url.PathEscape(owner) + "/" + url.PathEscape(name) + "/HEAD/.reddington/config.toml", nil
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.Path = strings.TrimRight(u.Path, "/") + "/.reddington/config.toml"
	return u.String(), nil
}
