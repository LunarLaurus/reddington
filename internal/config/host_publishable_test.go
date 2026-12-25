package config

import (
	"regexp"
	"strings"
)

// This file holds the publishability check that several host-template tests share. It names no deployment and holds no
// address literal, so it is exported with the repository; the test that feeds it private values stays internal.

var (
	// privateIPv4 matches an RFC 1918 address literal.
	privateIPv4 = regexp.MustCompile(`\b(10\.\d{1,3}|172\.(1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}\b`)
	// urlHost captures the host of an http or https URL.
	urlHost = regexp.MustCompile(`https?://([^/\s"'<>:]+)`)
	// hostPath matches an absolute path on a host: a deployment's own folders, which a template leaves to the operator.
	hostPath = regexp.MustCompile(`(^|[\s"'=])/(srv|home|opt|mnt|root|var/lib)/`)
)

// errorer is the part of testing.T that checkPublishable uses, so a test can count what it reports.
type errorer interface {
	Helper()
	Errorf(format string, args ...any)
}

// publicHosts are the only hosts a published template or runbook may name in a URL.
var publicHosts = map[string]bool{"github.com": true, "example.org": true, "example.com": true}

// checkPublishable fails when text names something that belongs to one deployment: a private address, a host other
// than the public ones, or an absolute host path. It names no deployment itself, so the test can be published too.
func checkPublishable(t errorer, name, text string) {
	t.Helper()
	if m := privateIPv4.FindString(text); m != "" {
		t.Errorf("%s names the private address %s: use a placeholder", name, m)
	}
	for _, m := range urlHost.FindAllStringSubmatch(text, -1) {
		if !publicHosts[strings.ToLower(m[1])] {
			t.Errorf("%s names the host %s in a URL: use a placeholder", name, m[1])
		}
	}
	if m := hostPath.FindString(text); m != "" {
		t.Errorf("%s names a host path (%s): use a placeholder", name, strings.TrimSpace(m))
	}
}
