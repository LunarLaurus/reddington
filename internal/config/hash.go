package config

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// canonicalBytes serialises a Config through the struct, in declaration order,
// so that input key order, comments and whitespace cannot affect the result.
func canonicalBytes(c *Config) ([]byte, error) {
	if c == nil {
		return nil, fmt.Errorf("config: cannot canonicalise nil config")
	}
	b, err := toml.Marshal(c)
	if err != nil {
		return nil, fmt.Errorf("config: marshal canonical toml: %w", err)
	}
	return b, nil
}

// configHash is the lowercase hex SHA-256 of the canonical TOML bytes.
func configHash(c *Config) (string, error) {
	b, err := canonicalBytes(c)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// repoSlug derives a stable URL-safe slug from a repository URL: the lowercased
// host and path with every run of non-alphanumeric characters collapsed to '-'.
func repoSlug(repo string) string {
	u, err := url.Parse(repo)
	if err != nil || u.Host == "" {
		return ""
	}
	raw := strings.ToLower(u.Hostname() + u.Path)
	var b strings.Builder
	dash := false
	for _, r := range raw {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
			dash = false
		default:
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
				dash = true
			}
		}
	}
	return strings.Trim(b.String(), "-")
}

// projectID is slug(repo) + "-" + the first 12 hex chars of the config hash.
// A hyphen is used instead of a colon so the derived id is accepted by both
// the server registry and Windows filesystem paths without escaping.
func projectID(c *Config) (string, error) {
	if err := validateConfig(c); err != nil {
		return "", err
	}
	h, err := configHash(c)
	if err != nil {
		return "", err
	}
	slug := repoSlug(c.Project.Repo)
	if slug == "" {
		return "", fmt.Errorf("project.repo: cannot derive a slug from %q", c.Project.Repo)
	}
	return slug + "-" + h[:12], nil
}
