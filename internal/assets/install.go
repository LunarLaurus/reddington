package assets

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/platform"
)

// Fetcher opens a byte stream for a manifest URL. Tests inject fakes; the two
// real implementations cover network and fully offline (bundled) sources.
type Fetcher interface {
	Open(ctx context.Context, ref string) (io.ReadCloser, error)
}

// TokenFetcher is a Fetcher that can also send a token to a private link. The
// Installer uses it when a manifest entry names a token_env. A Fetcher that is
// not a TokenFetcher (a local file source, a test fake) is given the plain URL.
type TokenFetcher interface {
	Fetcher
	// OpenWithToken opens ref and sends the token in an Authorization header.
	// scheme is "token" (the default when empty) or "bearer".
	OpenWithToken(ctx context.Context, ref, scheme, token string) (io.ReadCloser, error)
}

// maxRedirects matches the net/http default.
const maxRedirects = 10

// HTTPFetcher fetches http(s) URLs. Client may be nil (http.DefaultClient).
type HTTPFetcher struct {
	Client *http.Client
}

// Open fetches ref without any credentials.
func (f HTTPFetcher) Open(ctx context.Context, ref string) (io.ReadCloser, error) {
	return f.open(ctx, ref, "")
}

// OpenWithToken fetches ref with "Authorization: token <value>" or, for the
// "bearer" scheme, "Authorization: Bearer <value>". The URL must be https. The
// header is sent only to the original scheme, host and port: a redirect to any
// other origin (or to http) is followed without it.
func (f HTTPFetcher) OpenWithToken(ctx context.Context, ref, scheme, token string) (io.ReadCloser, error) {
	header, err := authHeader(scheme, token)
	if err != nil {
		return nil, err
	}
	return f.open(ctx, ref, header)
}

// authHeader builds the Authorization value. The error never holds the token.
func authHeader(scheme, token string) (string, error) {
	if token == "" {
		return "", fmt.Errorf("the token is empty")
	}
	for _, r := range token {
		if r <= 0x20 || r == 0x7f {
			return "", fmt.Errorf("the token holds a space or control character")
		}
	}
	switch strings.ToLower(scheme) {
	case "", TokenSchemeToken:
		return "token " + token, nil
	case TokenSchemeBearer:
		return "Bearer " + token, nil
	}
	return "", fmt.Errorf("unknown token scheme %q", scheme)
}

// sameOrigin reports whether two URLs share scheme, host and port.
func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && strings.EqualFold(a.Host, b.Host)
}

func (f HTTPFetcher) open(ctx context.Context, ref, authorization string) (io.ReadCloser, error) {
	u, err := url.Parse(ref)
	if err != nil {
		return nil, fmt.Errorf("invalid asset url %q: %w", safeRef(ref), err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unsupported asset url scheme %q", u.Scheme)
	}
	if authorization != "" && u.Scheme != "https" {
		return nil, fmt.Errorf("refusing to send a token over %s: the asset url must be https", u.Scheme)
	}
	base := f.Client
	if base == nil {
		base = http.DefaultClient
	}
	// Work on a copy so the caller's client keeps its own redirect policy.
	client := *base
	prior := base.CheckRedirect
	dropped := false
	client.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if prior != nil {
			if err := prior(req, via); err != nil {
				return err
			}
		} else if len(via) >= maxRedirects {
			return fmt.Errorf("stopped after %d redirects", maxRedirects)
		}
		if authorization != "" {
			// Once the chain leaves the original origin (or https), the token
			// is gone for good, even if a later hop comes back.
			if dropped || req.URL.Scheme != "https" || !sameOrigin(req.URL, via[0].URL) {
				dropped = true
				req.Header.Del("Authorization")
			} else {
				//nolint:gosec // G119: re-added only for an https hop to the same origin as the first request, never after the chain left it
				req.Header.Set("Authorization", authorization)
			}
		}
		return nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("build asset request: %w", err)
	}
	if authorization != "" {
		req.Header.Set("Authorization", authorization)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch asset: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("fetch asset: status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// FileFetcher reads assets from a local root. It is the offline/full-bundle
// source and refuses absolute paths and escapes from Root.
type FileFetcher struct {
	Root string
}

func (f FileFetcher) Open(ctx context.Context, ref string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	path := ref
	if strings.Contains(ref, "://") {
		u, err := url.Parse(ref)
		if err != nil || u.Scheme != "file" || (u.Host != "" && u.Host != "localhost") {
			return nil, fmt.Errorf("unsupported local asset ref %q", safeRef(ref))
		}
		path = u.Path
		// file:///C:/... on Windows.
		if len(path) >= 3 && path[0] == '/' && path[2] == ':' {
			path = path[1:]
		}
	}
	if filepath.IsAbs(path) {
		return nil, fmt.Errorf("local asset ref must be relative to root")
	}
	joined := filepath.Join(f.Root, path)
	rel, err := filepath.Rel(f.Root, joined)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return nil, fmt.Errorf("local asset ref escapes root")
	}
	return os.Open(joined) //nolint:gosec // G304: the path is joined under Root and checked not to escape it
}

// SafeRef strips any userinfo before a URL is put in an error message or log.
// It works textually first, so even a malformed URL cannot leak a credential.
func SafeRef(ref string) string {
	if i := strings.Index(ref, "://"); i >= 0 {
		rest := ref[i+3:]
		if at := strings.Index(rest, "@"); at >= 0 {
			return ref[:i+3] + rest[at+1:]
		}
	}
	u, err := url.Parse(ref)
	if err != nil {
		return "<invalid url>"
	}
	if u.User != nil {
		u.User = nil
	}
	return u.String()
}

func safeRef(ref string) string { return SafeRef(ref) }

// Installer downloads assets into a hash-and-size verified, versioned cache.
type Installer struct {
	App     string
	Fetcher Fetcher
	Retries int // number of extra attempts after a failed download
	// Limits bounds an unpack; a zero field takes the Default value.
	Limits UnpackLimits
	// Getenv reads the token named by a manifest token_env. Nil means os.Getenv.
	Getenv func(string) string
	// Root, when set, is the one directory the assets live in: the download is stored at Root/<name> and the unpacked tree
	// at Root/unpacked/<name>, with no app, project or config-hash level. A container volume uses this. Empty means the
	// per-project cache under the user data directory.
	Root string
}

// Install returns the already-installed asset when its bytes still match the
// pin, so a second launch never needs the network. A failed attempt never
// touches the installed copy: bytes land in a temp file first and are only
// published by a rename after verification succeeds.
//
// When the manifest asks for an unpack, the verified download is then unpacked
// into UnpackedDir. An unpack failure is not retried (it would fail the same
// way) and does not delete the verified download, so the next attempt unpacks
// again without fetching.
func (i Installer) Install(ctx context.Context, projectID, configHash string, m AssetManifest) (InstalledAsset, error) {
	asset, err := i.installFile(ctx, projectID, configHash, m)
	if err != nil {
		return InstalledAsset{}, err
	}
	if !wantsUnpack(m) {
		return asset, nil
	}
	if err := ensureUnpacked(ctx, asset.Path, m, i.Limits); err != nil {
		return InstalledAsset{}, fmt.Errorf("install asset %s: %w", m.Name, err)
	}
	asset.Unpacked = unpackedPath(asset.Path, m.Name)
	return asset, nil
}

func (i Installer) installFile(ctx context.Context, projectID, configHash string, m AssetManifest) (InstalledAsset, error) {
	switch m.Unpack {
	case "", UnpackNone, UnpackZip, UnpackTarGz, UnpackISO9660:
	default:
		return InstalledAsset{}, fmt.Errorf("asset %s: unknown unpack kind %q", m.Name, m.Unpack)
	}
	if strings.EqualFold(m.Name, unpackedDirName) {
		return InstalledAsset{}, fmt.Errorf("asset name %q is reserved", m.Name)
	}
	wantHash, err := NormaliseHash(m.SHA256)
	if err != nil {
		return InstalledAsset{}, fmt.Errorf("asset %s: %w", m.Name, err)
	}
	if !validComponent(m.Name) {
		return InstalledAsset{}, fmt.Errorf("invalid asset name %q", m.Name)
	}
	if m.Size < 0 {
		return InstalledAsset{}, fmt.Errorf("asset %s: size must not be negative", m.Name)
	}
	target, err := i.assetPath(projectID, configHash, m.Name)
	if err != nil {
		return InstalledAsset{}, err
	}
	if existing, ok := installedMatches(target, wantHash, m.Size); ok {
		return existing, nil
	}
	attempts := i.Retries + 1
	if attempts < 1 {
		attempts = 1
	}
	var lastErr error
	for attempt := 0; attempt < attempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return InstalledAsset{}, err
		}
		asset, err := i.download(ctx, target, m, wantHash)
		if err == nil {
			return asset, nil
		}
		lastErr = err
	}
	return InstalledAsset{}, fmt.Errorf("install asset %s: %w", m.Name, lastErr)
}

// assetPath is where the download of one asset is stored.
func (i Installer) assetPath(projectID, configHash, name string) (string, error) {
	if i.Root != "" {
		return filepath.Join(i.Root, name), nil
	}
	return platform.AssetDir(i.App, projectID, configHash, name)
}

func (i Installer) download(ctx context.Context, target string, m AssetManifest, wantHash string) (InstalledAsset, error) {
	if i.Fetcher == nil {
		return InstalledAsset{}, fmt.Errorf("no fetcher configured")
	}
	body, err := i.open(ctx, m)
	if err != nil {
		return InstalledAsset{}, err
	}
	defer func() { _ = body.Close() }()

	// The temp file sits in the target directory so the final rename stays on
	// one volume, and a CD image is streamed to disk, never held in memory.
	dir := filepath.Dir(target)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return InstalledAsset{}, fmt.Errorf("create asset directory: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".reddington-tmp-")
	if err != nil {
		return InstalledAsset{}, fmt.Errorf("create download temp file: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()

	// Read one byte past the pin, so a server that sends too much is caught
	// without writing the rest of its stream to disk.
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(body, m.Size+1))
	if copyErr == nil {
		copyErr = tmp.Sync()
	}
	if closeErr := tmp.Close(); copyErr == nil {
		copyErr = closeErr
	}
	if copyErr != nil {
		return InstalledAsset{}, fmt.Errorf("download asset: %w", copyErr)
	}
	if n > m.Size {
		return InstalledAsset{}, fmt.Errorf("size mismatch: got more than %d bytes, want %d", m.Size, m.Size)
	}
	if n != m.Size {
		return InstalledAsset{}, fmt.Errorf("size mismatch: got %d bytes, want %d", n, m.Size)
	}
	gotHash := hex.EncodeToString(h.Sum(nil))
	if gotHash != wantHash {
		return InstalledAsset{}, fmt.Errorf("sha256 mismatch: got %s, want %s", gotHash, wantHash)
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		return InstalledAsset{}, fmt.Errorf("install asset: %w", err)
	}
	if err := os.Rename(tmpName, target); err != nil {
		return InstalledAsset{}, fmt.Errorf("install asset: %w", err)
	}
	return InstalledAsset{Name: m.Name, Path: target, Size: n, SHA256: gotHash}, nil
}

// open starts the download. When the entry names a token_env and the fetcher
// can send one, the token is read from the environment here, at the last
// moment; its value is never stored, and no error text repeats it.
func (i Installer) open(ctx context.Context, m AssetManifest) (io.ReadCloser, error) {
	if m.TokenEnv != "" {
		if !ValidTokenEnv(m.TokenEnv) {
			return nil, fmt.Errorf("asset %s: token_env %q is not allowed: it must match %s (the REDDINGTON_ASSET_ family)",
				m.Name, m.TokenEnv, tokenEnvPattern)
		}
		if tf, ok := i.Fetcher.(TokenFetcher); ok {
			getenv := i.Getenv
			if getenv == nil {
				getenv = os.Getenv
			}
			token := strings.TrimSpace(getenv(m.TokenEnv))
			if token == "" {
				return nil, fmt.Errorf("environment variable %s is not set or is empty; it holds the token for asset %s",
					m.TokenEnv, m.Name)
			}
			body, err := tf.OpenWithToken(ctx, m.URL, m.TokenScheme, token)
			if err != nil {
				return nil, fmt.Errorf("token from %s: %w", m.TokenEnv, err)
			}
			return body, nil
		}
	}
	return i.Fetcher.Open(ctx, m.URL)
}
