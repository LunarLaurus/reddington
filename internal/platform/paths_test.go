package platform

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestDataDirIsNamespaced(t *testing.T) {
	got, err := DataDir(AppName)
	if err != nil {
		t.Fatalf("DataDir: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(got), "/"+AppName) {
		t.Fatalf("DataDir = %q, want suffix /reddington", got)
	}
	if !filepath.IsAbs(got) {
		t.Fatalf("DataDir = %q, want absolute path", got)
	}
}

func TestCacheDirIsNamespaced(t *testing.T) {
	got, err := CacheDir(AppName)
	if err != nil {
		t.Fatalf("CacheDir: %v", err)
	}
	if !strings.HasSuffix(filepath.ToSlash(got), "/"+AppName) {
		t.Fatalf("CacheDir = %q, want suffix /reddington", got)
	}
}

func TestAssetDirRejectsEscapes(t *testing.T) {
	cases := [][]string{
		{"reddington", "..", "abc", "tool"},
		{"reddington", "proj", "..", "tool"},
		{"reddington", "proj", "abc", "../tool"},
		{"reddington", "proj", "abc", `a\b`},
		{"", "proj", "abc", "tool"},
	}
	for _, c := range cases {
		if _, err := AssetDir(c[0], c[1], c[2], c[3]); err == nil {
			t.Errorf("AssetDir(%q) accepted an unsafe component", c)
		}
	}
}

func TestAssetDirNamespacesByProjectAndConfig(t *testing.T) {
	a, err := AssetDir(AppName, "bh", "hash1", "cc")
	if err != nil {
		t.Fatal(err)
	}
	b, err := AssetDir(AppName, "bh", "hash2", "cc")
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("different config hashes collided: %q", a)
	}
	if !strings.Contains(filepath.ToSlash(a), "/assets/bh/hash1/cc") {
		t.Fatalf("unexpected asset path %q", a)
	}
}

func TestStateAndLogsDirs(t *testing.T) {
	s, err := StateDir(AppName)
	if err != nil {
		t.Fatal(err)
	}
	l, err := LogsDir(AppName)
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(s) != "state" || filepath.Base(l) != "logs" {
		t.Fatalf("state=%q logs=%q", s, l)
	}
}
