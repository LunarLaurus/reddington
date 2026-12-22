package gate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// symlinkOrSkip makes a symbolic link, or skips the test where the platform will not allow one.
func symlinkOrSkip(t *testing.T, target, link string) {
	t.Helper()
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("cannot create a symbolic link here: %v", err)
	}
}

func inTempTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	return dir
}

func TestScanTreeRefusesASymlinkedSource(t *testing.T) {
	inTempTree(t)
	outside := filepath.Join(t.TempDir(), "real.h")
	if err := os.WriteFile(outside, []byte("typedef int T;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, outside, "link.h")
	err := ScanTree(".")
	var re *RefusedError
	if !errors.As(err, &re) || !strings.Contains(err.Error(), "symbolic link") || !strings.Contains(err.Error(), "link.h") {
		t.Fatalf("err = %v", err)
	}
}

func TestScanTreeSizeLimit(t *testing.T) {
	inTempTree(t)
	write := func(name string, n int) {
		t.Helper()
		if err := os.WriteFile(name, make([]byte, n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("exact.h", maxScanFile) // exactly the limit is still read (and is clean: all NUL bytes)
	if err := ScanTree("."); err != nil {
		t.Fatalf("a file of exactly %d bytes was refused: %v", maxScanFile, err)
	}
	write("big.h", maxScanFile+1)
	err := ScanTree(".")
	var re *RefusedError
	if !errors.As(err, &re) || !strings.Contains(err.Error(), "oversize") || !strings.Contains(err.Error(), "big.h") {
		t.Fatalf("a file of %d bytes: err = %v", maxScanFile+1, err)
	}
}

func TestScanTreeIgnoresOtherExtensionsAndGit(t *testing.T) {
	inTempTree(t)
	if err := os.MkdirAll(".git", 0o755); err != nil {
		t.Fatal(err)
	}
	for name, content := range map[string]string{
		".git/hook.h": "__asm\n", "notes.txt": "__asm\n", "data.bin": "_emit\n",
	} {
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := ScanTree("."); err != nil {
		t.Fatalf("files that are not sources were scanned: %v", err)
	}
}

func TestCheckInsideTree(t *testing.T) {
	dir := inTempTree(t)
	if err := os.WriteFile("f.cpp", []byte("int f();\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkInsideTree("f.cpp"); err != nil {
		t.Fatalf("a plain source: %v", err)
	}
	if err := checkInsideTree("missing.cpp"); err == nil {
		t.Fatal("a missing source passed")
	}
	symlinkOrSkip(t, "f.cpp", "same.cpp")
	if err := checkInsideTree("same.cpp"); err != nil {
		t.Fatalf("a link that stays inside the tree: %v", err)
	}
	symlinkOrSkip(t, filepath.Join(dir, "f.cpp"), "abs.cpp") // a link by absolute path that stays inside
	if err := checkInsideTree("abs.cpp"); err != nil {
		t.Fatalf("an absolute link that stays inside the tree: %v", err)
	}
	outside := filepath.Join(t.TempDir(), "evil.cpp")
	if err := os.WriteFile(outside, []byte("int g();\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, outside, "escape.cpp")
	err := checkInsideTree("escape.cpp")
	if err == nil || !strings.Contains(err.Error(), "outside the scratch tree") {
		t.Fatalf("a link out of the tree: %v", err)
	}
	// A directory link that leaves the tree, with the source below it.
	outDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(outDir, "h.cpp"), []byte("int h();\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, outDir, filepath.Join(dir, "linked"))
	if err := checkInsideTree("linked/h.cpp"); err == nil {
		t.Fatal("a source below a directory link that leaves the tree passed")
	}
}

func TestCheckRefusesASymlinkedSourceBeforeCompiling(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	outside := filepath.Join(t.TempDir(), "evil.cpp")
	if err := os.WriteFile(outside, []byte("int f() { return 0; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove("f.cpp"); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, outside, "f.cpp")
	stub := &stubRunner{object: omfWith(body)}
	_, err := Check(context.Background(), cfg, stub)
	if err == nil || !strings.Contains(err.Error(), "outside the scratch tree") || stub.name != "" {
		t.Fatalf("err = %v, compiler ran: %v", err, stub.name != "")
	}
}

func TestRequireOutsideTree(t *testing.T) {
	inTempTree(t)
	elsewhere := t.TempDir()
	plainOutside := filepath.Join(elsewhere, "list.toml")
	if err := os.WriteFile(plainOutside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RequireOutsideTree(plainOutside); err != nil {
		t.Fatalf("a file outside the tree: %v", err)
	}
	if err := os.WriteFile("inside.toml", []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RequireOutsideTree("inside.toml"); err == nil || !strings.Contains(err.Error(), "inside the scratch tree") {
		t.Fatalf("a file inside the tree: %v", err)
	}
	if err := RequireOutsideTree("missing.toml"); err == nil {
		t.Fatal("a missing file passed")
	}
	// A path outside the tree that links into it resolves inside and is refused.
	symlinkOrSkip(t, filepath.Join(mustAbs(t, "."), "inside.toml"), filepath.Join(elsewhere, "into.toml"))
	if err := RequireOutsideTree(filepath.Join(elsewhere, "into.toml")); err == nil {
		t.Fatal("an outside link that resolves into the tree passed")
	}
	// A link inside the tree that points outside is still a path the patch controls: the patch can repoint it.
	symlinkOrSkip(t, plainOutside, "pointer.toml")
	if err := RequireOutsideTree("pointer.toml"); err == nil {
		t.Fatal("a link that lives in the tree passed because its target is outside")
	}
}

func mustAbs(t *testing.T, p string) string {
	t.Helper()
	abs, err := filepath.EvalSymlinks(p)
	if err != nil {
		t.Fatal(err)
	}
	abs, err = filepath.Abs(abs)
	if err != nil {
		t.Fatal(err)
	}
	return abs
}

func TestWinePathDriveAndRelativeForms(t *testing.T) {
	cases := map[string]string{
		"c:/bc5/BIN":             `c:\bc5\BIN`,
		`C:\bc5/INCLUDE`:         `C:\bc5\INCLUDE`,
		"C:/":                    `C:\`,
		"./src/f.cpp":            `.\src\f.cpp`,
		"src/sub/f.cpp":          `src\sub\f.cpp`,
		"f.cpp":                  `f.cpp`,
		"":                       ``,
		"/a b/c":                 `Z:\a b\c`,
		"//double/slash":         `Z:\\double\slash`,
		"/tmp/x86gate-123/out.o": `Z:\tmp\x86gate-123\out.o`,
	}
	for in, want := range cases {
		if got := WinePath(in); got != want {
			t.Errorf("WinePath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestRequireOutsideTreeWhenTheWorkingDirectoryIsReachedByALink(t *testing.T) {
	real := t.TempDir()
	linkParent := t.TempDir()
	linkedCwd := filepath.Join(linkParent, "cwd")
	symlinkOrSkip(t, real, linkedCwd)
	t.Chdir(linkedCwd)
	elsewhere := t.TempDir()
	outside := filepath.Join(elsewhere, "target.toml")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, outside, filepath.Join(real, "pointer.toml"))
	// The same in-tree link spelled by its real path and by the path through the working directory link.
	for _, spelled := range []string{filepath.Join(real, "pointer.toml"), filepath.Join(linkedCwd, "pointer.toml")} {
		if err := RequireOutsideTree(spelled); err == nil {
			t.Errorf("%s: a link in the tree passed", spelled)
		}
	}
	if err := RequireOutsideTree(outside); err != nil {
		t.Errorf("a file outside the tree: %v", err)
	}
}
