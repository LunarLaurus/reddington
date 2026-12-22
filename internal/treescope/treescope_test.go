package treescope

import (
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

func write(t *testing.T, root, rel, text string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// sampleTree is shaped like a fresh clone of a project: its own source and headers, the matching kit, tests, tools, docs,
// a git directory, and one function source that lives outside src/.
func sampleTree(t *testing.T) string {
	root := t.TempDir()
	for _, rel := range []string{
		"src/a.cpp", "src/deep/b.cpp", "include/x.h", "include/sub/y.h", "lib/decl.cpp",
		"kit/example/shapes.cpp", "tests/leaf/t.cpp", "tools/gen.py", "docs/guide.md", "README.md",
		".git/config", ".reddington/config.toml", "srcx/near.cpp", "src.cpp",
	} {
		write(t, root, rel, "// "+rel+"\n")
	}
	return root
}

func keys(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func TestInScope(t *testing.T) {
	cases := []struct {
		rel  string
		want bool
	}{
		{"src/a.cpp", true}, {"src/deep/b.cpp", true}, {"include/x.h", true}, {"lib/decl.cpp", true},
		{"kit/example/shapes.cpp", false}, {"tests/leaf/t.cpp", false}, {"README.md", false}, {".git/config", false},
		{"srcx/near.cpp", false}, {"src.cpp", false}, {"src", false}, {"includes/x.h", false},
	}
	for _, tc := range cases {
		if got := InScope(tc.rel, "lib/decl.cpp"); got != tc.want {
			t.Errorf("InScope(%q) = %v, want %v", tc.rel, got, tc.want)
		}
	}
}

func TestLoadReadsOnlyTheScope(t *testing.T) {
	root := sampleTree(t)
	got, err := Load(root, "lib/decl.cpp")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"include/sub/y.h", "include/x.h", "lib/decl.cpp", "src/a.cpp", "src/deep/b.cpp"}
	if g := strings.Join(keys(got), " "); g != strings.Join(want, " ") {
		t.Fatalf("Load = %v, want %v", keys(got), want)
	}
	if string(got["src/a.cpp"]) != "// src/a.cpp\n" {
		t.Fatalf("content = %q", got["src/a.cpp"])
	}
}

func TestLoadIgnoresALinkInsideTheScope(t *testing.T) {
	root := sampleTree(t)
	outside := filepath.Join(t.TempDir(), "secret.cpp")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(root, "src", "link.cpp")); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
	got, err := Load(root, "lib/decl.cpp")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := got["src/link.cpp"]; ok {
		t.Fatal("a symbolic link was read")
	}
}

func TestLoadCapsAreEnforced(t *testing.T) {
	root := sampleTree(t)
	if _, err := load(root, "lib/decl.cpp", 3, MaxFileBytes); err == nil || !strings.Contains(err.Error(), "more than 3 files") {
		t.Fatalf("file cap: err = %v", err)
	}
	if _, err := load(root, "lib/decl.cpp", MaxFiles, 5); err == nil || !strings.Contains(err.Error(), "exceeds 5 bytes") {
		t.Fatalf("byte cap: err = %v", err)
	}
	if _, err := Load(t.TempDir(), "lib/decl.cpp"); err == nil {
		t.Fatal("an empty scope was accepted")
	}
	if _, err := Load(filepath.Join(root, "missing"), "lib/decl.cpp"); err == nil {
		t.Fatal("a missing root was accepted")
	}
}

func TestLoadRefusesAnUnsafeDeclaredSource(t *testing.T) {
	root := sampleTree(t)
	for _, src := range []string{"", "../x.cpp", "/abs.cpp", `a\b.cpp`, "a/../../b.cpp"} {
		if _, err := Load(root, src); err == nil {
			t.Errorf("declared source %q was accepted", src)
		}
	}
}

func TestCopyWritesOnlyTheScope(t *testing.T) {
	root := sampleTree(t)
	dst := t.TempDir()
	if err := Copy(root, dst, "lib/decl.cpp"); err != nil {
		t.Fatal(err)
	}
	got, err := Load(dst, "lib/decl.cpp")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"include/sub/y.h", "include/x.h", "lib/decl.cpp", "src/a.cpp", "src/deep/b.cpp"}
	if g := strings.Join(keys(got), " "); g != strings.Join(want, " ") {
		t.Fatalf("copied %v, want %v", keys(got), want)
	}
	for _, rel := range []string{".git", "kit", "tests", "tools", "docs", "README.md", ".reddington"} {
		if _, err := os.Stat(filepath.Join(dst, rel)); !os.IsNotExist(err) {
			t.Errorf("%s was copied (%v)", rel, err)
		}
	}
	if err := Copy(filepath.Join(root, "missing"), t.TempDir(), "lib/decl.cpp"); err == nil {
		t.Fatal("a missing source tree was accepted")
	}
}

func TestCheckPatch(t *testing.T) {
	ok := map[string][]byte{"src/a.cpp": nil, "include/x.h": nil, "lib/decl.cpp": nil}
	if err := CheckPatch(ok, "lib/decl.cpp"); err != nil {
		t.Fatalf("an in-scope patch was refused: %v", err)
	}
	for _, rel := range []string{"kit/example/shapes.cpp", "tests/t.cpp", "README.md", ".reddington/flags", "tools/gen.py",
		"../src/a.cpp", "/src/a.cpp", `src\a.cpp`, "src/../kit/k.cpp", "src/./a.cpp"} {
		err := CheckPatch(map[string][]byte{"src/a.cpp": nil, rel: nil}, "lib/decl.cpp")
		if err == nil {
			t.Errorf("a patch touching %q was accepted", rel)
			continue
		}
		if !strings.Contains(err.Error(), strconv.Quote(rel)) {
			t.Errorf("the error %q does not name %q", err, rel)
		}
	}
}
