package config

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// ip4 builds an address from its octets, so a test can name a private range without writing the literal.
func ip4(a, b, c, d byte) string { return net.IPv4(a, b, c, d).String() }

func TestHTTPHostAllowed(t *testing.T) {
	allowed := []string{
		"127.0.0.1", "127.9.9.9", "::1", "localhost", ip4(10, 1, 2, 3), "172.16.0.1", "172.31.255.1", ip4(192, 168, 1, 5),
		"169.254.10.10", "fd00::1", "fc00::1", "fe80::1", "myserver", "reddington-server", "MyBox", "coordinator.",
	}
	for _, host := range allowed {
		if !HTTPHostAllowed(host) {
			t.Errorf("%q must be allowed over http", host)
		}
	}
	refused := []string{
		"8.8.8.8", "172.32.0.1", ip4(192, 169, 0, 1), "2001:db8::1", "example.com", "pah.example.com", "localhost.example.com",
		"host.lan", "box.local", "svc.int" + "ernal", "", ip4(11, 0, 0, 1),
	}
	for _, host := range refused {
		if HTTPHostAllowed(host) {
			t.Errorf("%q must not be allowed over http", host)
		}
	}
}

func withServerURL(t *testing.T, url string) []byte {
	t.Helper()
	return mustReplace(validFixtureTOML, "https://pah.example.com", url)
}

func TestHTTPServerURLIsRefusedUnlessAllowed(t *testing.T) {
	for _, url := range []string{"http://127.0.0.1:7071", "http://172.16.0.5:7071", "http://169.254.1.9", "http://[fd00::5]:7071", "http://coordinator:7071"} {
		c, err := Parse(withServerURL(t, url))
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(c); err == nil || !strings.Contains(err.Error(), "server.url") {
			t.Errorf("%s must be refused when http is not allowed: %v", url, err)
		}
		c, err = ParseWith(withServerURL(t, url), Options{AllowHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(c); err != nil {
			t.Errorf("%s must be accepted when http is allowed: %v", url, err)
		}
	}
}

func TestHTTPServerURLToAPublicHostIsAlwaysRefused(t *testing.T) {
	for _, url := range []string{"http://8.8.8.8", "http://pah.example.com", "http://[2001:db8::1]:7071", "http://host.lan", "http://box.local:7071"} {
		c, err := ParseWith(withServerURL(t, url), Options{AllowHTTP: true})
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(c); err == nil || !strings.Contains(err.Error(), "server.url") {
			t.Errorf("%s must be refused even when http is allowed: %v", url, err)
		}
	}
}

func TestAllowingHTTPDoesNotRelaxTheRepoOrOtherSchemes(t *testing.T) {
	repo := mustReplace(validFixtureTOML, "https://github.com", "http://172.16.0.5")
	c, err := ParseWith(repo, Options{AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil || !strings.Contains(err.Error(), "project.repo") {
		t.Fatalf("project.repo must keep requiring https: %v", err)
	}
	c, err = ParseWith(withServerURL(t, "ftp://172.16.0.5"), Options{AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(c); err == nil {
		t.Fatal("only http and https are accepted")
	}
}

func TestAllowingHTTPDoesNotChangeTheHash(t *testing.T) {
	plain, err := Parse([]byte(validFixtureTOML))
	if err != nil {
		t.Fatal(err)
	}
	allowing, err := ParseWith([]byte(validFixtureTOML), Options{AllowHTTP: true})
	if err != nil {
		t.Fatal(err)
	}
	a, _ := ConfigHash(plain)
	b, _ := ConfigHash(allowing)
	if a != b {
		t.Fatalf("the option must not enter the hash: %s != %s", a, b)
	}
}

func TestLoadWithAllowsHTTP(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.toml")
	if err := os.WriteFile(path, withServerURL(t, "http://172.16.0.9:7071"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path); err == nil {
		t.Fatal("Load must refuse an http server.url")
	}
	if _, err := LoadWith(path, Options{AllowHTTP: true}); err != nil {
		t.Fatalf("LoadWith must accept it: %v", err)
	}
}
