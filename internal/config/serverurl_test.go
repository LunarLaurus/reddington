package config

import (
	"strings"
	"testing"
)

// An empty server.url is valid in a committed config; the client takes the coordinator from --server or
// REDDINGTON_SERVER.
func TestEmptyServerURLValidates(t *testing.T) {
	src := mustReplace(validFixtureTOML, `"https://pah.example.com"`, `""`)
	c, err := Parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("an empty server.url must validate: %v", err)
	}
}

// A config with no server table at all is the same case: the url is absent.
func TestAbsentServerURLValidates(t *testing.T) {
	src := mustReplace(validFixtureTOML, `url = "https://pah.example.com"`, ``)
	c, err := Parse(src)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if err := Validate(c); err != nil {
		t.Fatalf("an absent server.url must validate: %v", err)
	}
}

// A url that is present is checked exactly as before.
func TestNonEmptyServerURLIsStillChecked(t *testing.T) {
	for _, bad := range []string{"localhost", "http://pah.example.com", "ftp://pah.example.com", "https://"} {
		c, err := Parse(mustReplace(validFixtureTOML, `"https://pah.example.com"`, `"`+bad+`"`))
		if err != nil {
			t.Fatalf("parse %q: %v", bad, err)
		}
		if err := Validate(c); err == nil || !strings.Contains(err.Error(), "server.url") {
			t.Errorf("server.url %q must be refused with an error naming server.url, got %v", bad, err)
		}
	}
}

// server.url is not in the hash, so dropping it changes nothing about a registration.
func TestDroppingServerURLDoesNotChangeTheHash(t *testing.T) {
	with, err := Parse([]byte(validFixtureTOML))
	if err != nil {
		t.Fatal(err)
	}
	without, err := Parse(mustReplace(validFixtureTOML, `"https://pah.example.com"`, `""`))
	if err != nil {
		t.Fatal(err)
	}
	a, err := ConfigHash(with)
	if err != nil {
		t.Fatal(err)
	}
	b, err := ConfigHash(without)
	if err != nil {
		t.Fatal(err)
	}
	if a != b {
		t.Fatalf("config hash moved when server.url was dropped: %s != %s", a, b)
	}
}
