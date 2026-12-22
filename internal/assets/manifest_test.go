package assets

import (
	"strings"
	"testing"
)

const (
	helloHash = "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
	worldHash = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9"
)

func TestParseManifestMapShape(t *testing.T) {
	data := []byte(`{
		"toolchain.zip": {
			"url": "https://example.com/toolchain.zip",
			"sha256": "2CF24DBA5FB0A30E26E83B2AC5B9E29E1B161E5C1FA7425E73043362938B9824",
			"size": 12,
			"unpack": "zip"
		}
	}`)
	got, err := ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("got %d assets, want 1", len(got))
	}
	want := AssetManifest{
		Name:   "toolchain.zip",
		URL:    "https://example.com/toolchain.zip",
		SHA256: helloHash,
		Size:   12,
		Unpack: "zip",
	}
	if got[0] != want {
		t.Fatalf("got %+v, want %+v", got[0], want)
	}
}

func TestParseManifestArrayShapePreservesOrder(t *testing.T) {
	data := []byte(`[
		{"name":"first.bin","url":"https://e/first","sha256":"` + worldHash + `","size":11},
		{"name":"second.bin","url":"https://e/second","sha256":"` + helloHash + `","size":5}
	]`)
	got, err := ParseManifest(data)
	if err != nil {
		t.Fatalf("ParseManifest: %v", err)
	}
	if len(got) != 2 || got[0].Name != "first.bin" || got[1].Name != "second.bin" {
		t.Fatalf("order/names wrong: %+v", got)
	}
}

func TestParseManifestRejectsHostileEntries(t *testing.T) {
	cases := []struct {
		name string
		data string
		want string
	}{
		{"null hash", `{"x":{"url":"https://e/x","sha256":null,"size":1}}`, "sha256"},
		{"missing hash", `{"x":{"url":"https://e/x","size":1}}`, "sha256"},
		{"short hash", `{"x":{"url":"https://e/x","sha256":"abcd","size":1}}`, "sha256"},
		{"non hex hash", `{"x":{"url":"https://e/x","sha256":"` + strings.Repeat("z", 64) + `","size":1}}`, "sha256"},
		{"missing url", `{"x":{"sha256":"` + helloHash + `","size":1}}`, "url"},
		{"empty name", `{"":{"url":"https://e/x","sha256":"` + helloHash + `","size":1}}`, "name"},
		{"traversal name", `[{"name":"../evil","url":"https://e/x","sha256":"` + helloHash + `","size":1}]`, "name"},
		{"backslash name", `[{"name":"..\\evil","url":"https://e/x","sha256":"` + helloHash + `","size":1}]`, "name"},
		{"negative size", `{"x":{"url":"https://e/x","sha256":"` + helloHash + `","size":-1}}`, "size"},
		{"duplicate name", `[{"name":"x","url":"https://e/x","sha256":"` + helloHash + `","size":1},{"name":"x","url":"https://e/y","sha256":"` + helloHash + `","size":1}]`, "duplicate"},
		{"invalid json", `{`, "manifest"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseManifest([]byte(tc.data))
			if err == nil {
				t.Fatal("expected error")
			}
			if !strings.Contains(strings.ToLower(err.Error()), tc.want) {
				t.Fatalf("error %q does not mention %q", err, tc.want)
			}
		})
	}
}
