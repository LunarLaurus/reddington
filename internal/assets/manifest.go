// Package assets downloads, verifies, installs and cleans up the pinned assets
// a decomp project declares. Every installed byte is SHA-256 and size checked
// before it reaches the user data directory.
package assets

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Asset kinds. An empty Kind means KindURL.
const (
	// KindURL is a plain download link: a raw file, an archive.org item, any https URL.
	KindURL = "url"
	// KindArchive is a forge source archive, for example ".../archive/<rev>.tar.gz".
	KindArchive = "archive"
)

// Unpack kinds. An empty Unpack means UnpackNone.
const (
	UnpackNone    = "none"
	UnpackZip     = "zip"
	UnpackTarGz   = "tar.gz"
	UnpackISO9660 = "iso9660"
)

// Token schemes for private links. An empty TokenScheme means TokenSchemeToken.
const (
	TokenSchemeToken  = "token"
	TokenSchemeBearer = "bearer"
)

// unpackedDirName is the directory, beside the downloaded assets of one config
// generation, that holds the unpacked trees. An asset may not use this name.
const unpackedDirName = "unpacked"

// UnpackRule narrows what is kept when an asset is unpacked. The strip count is
// applied first, then Include is matched on whole path components.
type UnpackRule struct {
	// Include lists path prefixes (after Strip) to keep. Empty keeps everything.
	Include []string
	// Strip is the number of leading path components to drop from every entry.
	Strip int
}

// AssetManifest is one pinned download. The bytes themselves are always stored
// exactly as downloaded; when Unpack is set they are also unpacked into a
// separate directory after the hash and size checks pass.
//
// Every field is comparable, so a plain manifest can be compared with ==.
type AssetManifest struct {
	Name   string `json:"name"`
	URL    string `json:"url"`
	SHA256 string `json:"sha256"`
	Size   int64  `json:"size"`
	// Unpack is "", "none", "zip", "tar.gz" or "iso9660".
	Unpack string `json:"unpack,omitempty"`
	// Kind is "" or "url" for a plain link, or "archive" for a forge tarball.
	Kind string `json:"kind,omitempty"`
	// TokenEnv names the environment variable that holds a token for a private
	// link. The value is never stored or logged.
	TokenEnv string `json:"token_env,omitempty"`
	// TokenScheme is "" or "token" for "Authorization: token <v>", or "bearer".
	TokenScheme string `json:"token_scheme,omitempty"`
	// Rule is nil unless the manifest set unpack_include or unpack_strip (or
	// the archive kind implied a strip).
	Rule *UnpackRule `json:"unpack_rule,omitempty"`
}

type manifestEntry struct {
	Name          string   `json:"name"`
	URL           string   `json:"url"`
	SHA256        string   `json:"sha256"`
	Size          int64    `json:"size"`
	Unpack        string   `json:"unpack"`
	Kind          string   `json:"kind"`
	TokenEnv      string   `json:"token_env"`
	TokenScheme   string   `json:"token_scheme"`
	UnpackInclude []string `json:"unpack_include"`
	UnpackStrip   *int     `json:"unpack_strip"`
}

// ParseManifest accepts both documented shapes: a JSON object keyed by asset
// name (as referenced by .reddington/config.toml) and an array of entries with
// an explicit "name" field. Hashes are normalised to lowercase hex.
func ParseManifest(data []byte) ([]AssetManifest, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return nil, fmt.Errorf("parse asset manifest: empty input")
	}
	if strings.HasPrefix(trimmed, "[") {
		var entries []manifestEntry
		if err := json.Unmarshal(data, &entries); err != nil {
			return nil, fmt.Errorf("parse asset manifest: %w", err)
		}
		out := make([]AssetManifest, 0, len(entries))
		seen := make(map[string]bool, len(entries))
		for _, entry := range entries {
			m, err := normaliseManifest(entry.Name, entry)
			if err != nil {
				return nil, err
			}
			if seen[m.Name] {
				return nil, fmt.Errorf("asset manifest: duplicate name %q", m.Name)
			}
			seen[m.Name] = true
			out = append(out, m)
		}
		return out, nil
	}
	var byName map[string]manifestEntry
	if err := json.Unmarshal(data, &byName); err != nil {
		return nil, fmt.Errorf("parse asset manifest: %w", err)
	}
	names := make([]string, 0, len(byName))
	for name := range byName {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]AssetManifest, 0, len(names))
	for _, name := range names {
		m, err := normaliseManifest(name, byName[name])
		if err != nil {
			return nil, err
		}
		out = append(out, m)
	}
	return out, nil
}

func normaliseManifest(name string, e manifestEntry) (AssetManifest, error) {
	if e.Name != "" && e.Name != name {
		return AssetManifest{}, fmt.Errorf("asset manifest: conflicting name %q and %q", name, e.Name)
	}
	if !validComponent(name) {
		return AssetManifest{}, fmt.Errorf("asset manifest: invalid name %q", name)
	}
	hash, err := NormaliseHash(e.SHA256)
	if err != nil {
		return AssetManifest{}, fmt.Errorf("asset %s: %w", name, err)
	}
	if strings.TrimSpace(e.URL) == "" {
		return AssetManifest{}, fmt.Errorf("asset %s: url is required", name)
	}
	if e.Size < 0 {
		return AssetManifest{}, fmt.Errorf("asset %s: size must not be negative", name)
	}
	m := AssetManifest{
		Name: name, URL: strings.TrimSpace(e.URL), SHA256: hash,
		Size: e.Size, Unpack: e.Unpack, Kind: e.Kind,
		TokenEnv: e.TokenEnv, TokenScheme: e.TokenScheme,
	}
	if err := normaliseSource(&m); err != nil {
		return AssetManifest{}, fmt.Errorf("asset %s: %w", name, err)
	}
	if err := normaliseUnpack(&m, e); err != nil {
		return AssetManifest{}, fmt.Errorf("asset %s: %w", name, err)
	}
	return m, nil
}

// normaliseSource validates kind and the private-link fields.
func normaliseSource(m *AssetManifest) error {
	switch m.Kind {
	case "", KindURL, KindArchive:
	default:
		return fmt.Errorf("unknown kind %q (want %q or %q)", m.Kind, KindURL, KindArchive)
	}
	if m.TokenEnv == "" {
		if m.TokenScheme != "" {
			return fmt.Errorf("token_scheme is set but token_env is not")
		}
		return nil
	}
	if !ValidTokenEnv(m.TokenEnv) {
		return fmt.Errorf("token_env %q is not allowed: it must match %s (the REDDINGTON_ASSET_ family)", m.TokenEnv, tokenEnvPattern)
	}
	switch strings.ToLower(m.TokenScheme) {
	case "", TokenSchemeToken, TokenSchemeBearer:
		m.TokenScheme = strings.ToLower(m.TokenScheme)
	default:
		return fmt.Errorf("unknown token_scheme %q (want %q or %q)", m.TokenScheme, TokenSchemeToken, TokenSchemeBearer)
	}
	u, err := url.Parse(m.URL)
	if err != nil || u.Scheme != "https" {
		return fmt.Errorf("token_env needs an https url, so the token is never sent in clear")
	}
	return nil
}

// normaliseUnpack validates the unpack kind, include prefixes and strip count.
func normaliseUnpack(m *AssetManifest, e manifestEntry) error {
	if strings.EqualFold(m.Name, unpackedDirName) {
		return fmt.Errorf("the name %q is reserved for the unpacked trees", unpackedDirName)
	}
	switch m.Unpack {
	case "", UnpackNone, UnpackZip, UnpackTarGz, UnpackISO9660:
	default:
		return fmt.Errorf("unknown unpack kind %q (want %q, %q or %q)", m.Unpack, UnpackZip, UnpackTarGz, UnpackISO9660)
	}
	if m.Kind == KindArchive && (m.Unpack == "" || m.Unpack == UnpackNone) {
		inferred := inferArchiveUnpack(m.URL)
		if inferred == "" {
			return fmt.Errorf("kind %q needs an unpack kind (zip or tar.gz) that the url does not imply", KindArchive)
		}
		m.Unpack = inferred
	}
	unpacks := m.Unpack != "" && m.Unpack != UnpackNone
	if !unpacks {
		if len(e.UnpackInclude) > 0 || e.UnpackStrip != nil {
			return fmt.Errorf("unpack_include and unpack_strip need an unpack kind")
		}
		return nil
	}
	rule := UnpackRule{}
	for _, raw := range e.UnpackInclude {
		prefix, err := cleanIncludePrefix(raw)
		if err != nil {
			return fmt.Errorf("unpack_include %q: %w", raw, err)
		}
		rule.Include = append(rule.Include, prefix)
	}
	switch {
	case e.UnpackStrip != nil:
		if *e.UnpackStrip < 0 || *e.UnpackStrip > maxUnpackStrip {
			return fmt.Errorf("unpack_strip must be between 0 and %d", maxUnpackStrip)
		}
		rule.Strip = *e.UnpackStrip
	case m.Kind == KindArchive:
		rule.Strip = 1 // a forge archive holds one top-level folder
	}
	if len(rule.Include) > 0 || rule.Strip > 0 {
		m.Rule = &rule
	}
	return nil
}

// inferArchiveUnpack picks the unpack kind from the URL path suffix.
func inferArchiveUnpack(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	p := strings.ToLower(u.Path)
	switch {
	case strings.HasSuffix(p, ".tar.gz"), strings.HasSuffix(p, ".tgz"):
		return UnpackTarGz
	case strings.HasSuffix(p, ".zip"):
		return UnpackZip
	}
	return ""
}

// tokenEnvPattern is the only shape of environment variable name a manifest may name for its token.
var tokenEnvPattern = regexp.MustCompile(`^REDDINGTON_ASSET_[A-Z0-9_]+$`)

// ValidTokenEnv reports whether name may be named by a manifest's token_env. A manifest chooses the variable the installer
// reads, and may come from a checkout that someone else can edit, so the name is confined to the REDDINGTON_ASSET_ family:
// it can never be the submission key, the verifier seed, HOME, PATH or any other secret of the process.
func ValidTokenEnv(name string) bool { return tokenEnvPattern.MatchString(name) }

// NormaliseHash validates a SHA-256 hex digest and lowercases it. A missing,
// null or malformed hash is always an error: hash-pinned means hash-present.
func NormaliseHash(s string) (string, error) {
	s = strings.TrimSpace(s)
	if len(s) != 64 {
		return "", fmt.Errorf("sha256 must be 64 hex characters, got %d", len(s))
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != 32 {
		return "", fmt.Errorf("sha256 is not valid hex")
	}
	return strings.ToLower(s), nil
}

func validComponent(s string) bool {
	if s == "" || s == "." || s == ".." || strings.ContainsAny(s, `/\`) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
