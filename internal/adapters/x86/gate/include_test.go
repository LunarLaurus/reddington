package gate

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestIncludeDirsComeBeforeTheCompilersOwnAndFollowTheRunnersPathForm(t *testing.T) {
	_, args, _, err := buildCommand(families["borland"], program{Path: "/opt/bc5/BIN/BCC32.EXE"}, "native", "/opt/bc5", "/tmp/g/out.obj", "src/f.cpp", []string{"-3"},
		[]string{"include", "more/headers"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-c", "-3", "-Iinclude", "-Imore/headers", "-I/opt/bc5/INCLUDE", "-o/tmp/g/out.obj", "src/f.cpp"}
	if strings.Join(args, "|") != strings.Join(want, "|") {
		t.Fatalf("native args = %q, want %q", args, want)
	}
	_, args, _, err = buildCommand(families["borland"], program{Path: "/opt/bc5/BIN/BCC32.EXE"}, "wine", "/opt/bc5", "/tmp/g/out.obj", "src/f.cpp", []string{"-3"},
		[]string{"include"})
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(args, "|"); !strings.Contains(got, `-Iinclude|-IZ:\opt\bc5\INCLUDE`) {
		t.Fatalf("under Wine the project directory is a relative Windows path and comes first: %q", args)
	}
}

func TestNoIncludeDirsLeavesTheCommandAsItWas(t *testing.T) {
	_, args, _, err := buildCommand(families["borland"], program{Path: "/opt/bc5/BIN/BCC32.EXE"}, "native", "/opt/bc5", "/tmp/g/out.obj", "src/f.cpp", []string{"-3"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"-c", "-3", "-I/opt/bc5/INCLUDE", "-o/tmp/g/out.obj", "src/f.cpp"}
	if strings.Join(args, "|") != strings.Join(want, "|") {
		t.Fatalf("args = %q, want %q", args, want)
	}
}

func TestCheckIncludeDirsAcceptsOnlyPlainDirectoriesInsideTheTree(t *testing.T) {
	tree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, "include", "sub"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tree, "afile"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Chdir(tree)
	for _, ok := range [][]string{nil, {"include"}, {"include/sub"}, {"include", "include/sub"}, {"./include"}} {
		if err := checkIncludeDirs(ok); err != nil {
			t.Errorf("checkIncludeDirs(%q) = %v, want accepted", ok, err)
		}
	}
	bad := map[string][]string{
		"outside the tree":           {"../elsewhere"},
		"an absolute path":           {"/etc"},
		"a drive path":               {"C:/headers"},
		"a list separator":           {"include;/etc"},
		"a switch":                   {"-Ievil"},
		"empty":                      {""},
		"a file, not a folder":       {"afile"},
		"a folder that is not there": {"nowhere"},
		"a space":                    {"include sub"},
	}
	for what, dirs := range bad {
		if err := checkIncludeDirs(dirs); err == nil {
			t.Errorf("%s: checkIncludeDirs(%q) was accepted", what, dirs)
		}
	}
}

func TestACompileWithAnIncludeDirPassesItToTheCompiler(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	if err := os.MkdirAll("include", 0o750); err != nil {
		t.Fatal(err)
	}
	cfg.IncludeDirs = []string{"include"}
	stub := &stubRunner{object: omfWith(body)}
	if _, err := Check(context.Background(), cfg, stub); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(stub.args, "|"), "-Iinclude|") {
		t.Fatalf("the compiler was not given the project directory: %q", stub.args)
	}
}

func TestACompileWithABadIncludeDirIsRefusedBeforeTheCompilerRuns(t *testing.T) {
	cfg := workspace(t, body, "int f() { return 0; }")
	cfg.IncludeDirs = []string{"../outside"}
	stub := &stubRunner{object: omfWith(body)}
	if _, err := Check(context.Background(), cfg, stub); err == nil {
		t.Fatal("an include directory outside the scratch tree must be refused")
	}
	if stub.name != "" {
		t.Fatalf("the compiler must not run after a refusal, but was called as %q", stub.name)
	}
}
