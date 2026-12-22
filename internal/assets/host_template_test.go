package assets

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	// The Borland C++ 4.5 CD image of the compilers registry (x86/bcc/4.5, part bcc4.5.iso).
	bcc45ISOSHA256 = "38964eb9e25a7f9509e330f58603f0b25fc567228704cc44757e743f9add6779"
	bcc45ISOSize   = 266217472
)

// The host template for the compiler asset must stay a manifest the installer accepts once its one placeholder is filled in,
// and it must pin the real disc and select the compiler tree by its full path (strip 0).
func TestTheWidgetWorkshopHostAssetTemplateIsAValidManifest(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "templates", "widget-workshop", "assets.json.template"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(raw)
	if !strings.Contains(text, "<PRIVATE_STORAGE_URL>") {
		t.Fatal("the template has no <PRIVATE_STORAGE_URL> placeholder")
	}
	if _, err := ParseManifest(raw); err == nil {
		t.Fatal("the template parsed with its placeholder still in it: an unfilled link must not be accepted")
	}
	filled := strings.ReplaceAll(text, "<PRIVATE_STORAGE_URL>", "https://storage.example.org/bcc4.5.iso")
	manifest, err := ParseManifest([]byte(filled))
	if err != nil {
		t.Fatalf("the filled template does not parse: %v", err)
	}
	if len(manifest) != 1 {
		t.Fatalf("%d entries, want 1", len(manifest))
	}
	m := manifest[0]
	if m.Name != "bcc4.5.iso" || m.SHA256 != bcc45ISOSHA256 || m.Size != bcc45ISOSize || m.Unpack != UnpackISO9660 ||
		m.TokenEnv != "REDDINGTON_ASSET_TOKEN" {
		t.Fatalf("entry = %+v", m)
	}
	if m.Rule == nil || m.Rule.Strip != 0 || strings.Join(m.Rule.Include, ",") != "BC45/BIN,BC45/INCLUDE,BC45/LIB" {
		t.Fatalf("rule = %+v, want strip 0 and BC45/BIN, BC45/INCLUDE, BC45/LIB (a strip would also take other programs' BIN directories)", m.Rule)
	}
}
