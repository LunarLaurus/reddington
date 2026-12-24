package server

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParsePortRanges(t *testing.T) {
	got, err := ParsePortRanges("8000-8999, 9100")
	if err != nil || len(got) != 2 || got[0] != [2]int{8000, 8999} || got[1] != [2]int{9100, 9100} {
		t.Fatalf("got %v, %v", got, err)
	}
	if got, err := ParsePortRanges(""); err != nil || len(got) != 1 || got[0] != [2]int{8000, 8999} {
		t.Fatalf("empty must take the default: %v, %v", got, err)
	}
	if got, err := ParsePortRanges("none"); err != nil || got != nil {
		t.Fatalf("none must refuse nothing: %v, %v", got, err)
	}
	for _, bad := range []string{"x", "9-1", "0-5", "1-70000", "80,,90"} {
		if _, err := ParsePortRanges(bad); err == nil {
			t.Errorf("%q must be refused", bad)
		}
	}
}

func TestListenAddressUsesTheReservedRanges(t *testing.T) {
	if err := validateListenAddress("0.0.0.0:8080", ""); err == nil || !strings.Contains(err.Error(), "reserved") {
		t.Fatalf("the default range must refuse 8080: %v", err)
	}
	if err := validateListenAddress("0.0.0.0:8080", "none"); err != nil {
		t.Fatalf("none must allow 8080: %v", err)
	}
	if err := validateListenAddress("0.0.0.0:9100", "9100"); err == nil {
		t.Fatal("a configured range must be refused")
	}
}

func TestDefaultConfigFileStaysByteIdentical(t *testing.T) {
	raw, err := json.Marshal(DefaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"reserved_ports", "connect_ttl_seconds", "max_pending", "signature_window", "ReadHeaderTimeout"} {
		if strings.Contains(string(raw), key) {
			t.Fatalf("the default config must not write %q: %s", key, raw)
		}
	}
}

func TestConfigLimitsFallBackToTheBuiltInValues(t *testing.T) {
	var c Config
	perIP, total := c.maxPending()
	if c.connectTTL() != connectTTL || perIP != maxPendingPerIP || total != maxPendingTotal ||
		c.signatureWindow() != signatureWindow || c.readHeaderTimeout() != DefaultReadHeaderTimeout {
		t.Fatal("a zero config must take every built-in limit")
	}
	c = Config{ConnectTTLSeconds: 60, MaxPendingPerIP: 2, MaxPendingTotal: 9, SignatureWindowSeconds: 30, ReadHeaderTimeout: time.Second}
	perIP, total = c.maxPending()
	if c.connectTTL() != time.Minute || perIP != 2 || total != 9 || c.signatureWindow() != 30*time.Second || c.readHeaderTimeout() != time.Second {
		t.Fatal("a set config must use its own limits")
	}
}
