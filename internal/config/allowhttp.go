package config

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// Options changes how a config is validated, never what it hashes to.
type Options struct {
	// AllowHTTP accepts a plain http server.url when its host is on a private network (see HTTPHostAllowed). Traffic to
	// such a server is not encrypted; manifests and leases stay signed, so what they say cannot be changed on the way.
	// project.repo always requires https.
	AllowHTTP bool
}

// ParseWith is Parse for a config validated under opts. A config remembers the options it was read with, so Validate on it
// applies them again.
func ParseWith(data []byte, opts Options) (*Config, error) {
	c, err := parseConfig(data)
	if err != nil {
		return nil, err
	}
	c.allowHTTP = opts.AllowHTTP
	return c, nil
}

// LoadWith is Load for a config validated under opts.
func LoadWith(path string, opts Options) (*Config, error) { return loadConfigWith(path, opts) }

// HTTPHostAllowed says whether a host may be reached over plain http when that is allowed: a loopback, private (RFC 1918,
// RFC 4193 unique-local) or link-local IP address, or a name of one label ("localhost", a compose service name). Any other
// host, a public address or a name with dots, needs https.
func HTTPHostAllowed(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return false
	}
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	return !strings.Contains(host, ".")
}

// requireServerURL checks server.url: https with a host, or, when allowHTTP, http to a host HTTPHostAllowed names.
func requireServerURL(field, raw string, allowHTTP bool) error {
	if !allowHTTP {
		return requireHTTPS(field, raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%s: invalid URL: %w", field, err)
	}
	switch {
	case strings.EqualFold(u.Scheme, "https") && u.Host != "":
		return nil
	case strings.EqualFold(u.Scheme, "http") && u.Host != "" && HTTPHostAllowed(u.Hostname()):
		return nil
	}
	return fmt.Errorf("%s: %q must be an https URL with a host, or an http URL to a loopback or private address or a one-label name", field, raw)
}
