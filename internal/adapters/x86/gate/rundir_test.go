package gate

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// cl starts its passes by name from the directory it runs in (".\c1", ".\c2"), so a file of that name in the tree would
// run in the compiler's place and write any object it likes.
func TestACompilerPassInTheTreeIsRefused(t *testing.T) {
	for _, name := range []string{"c1", "C1", "c2", "C2.exe", "c1.EXE", "c2.dll", "C1XX", "c1xx.dll", "c1xx.exe"} {
		cfg := workspace(t, body, "int f() { return 0; }\n")
		if err := os.WriteFile(name, []byte("MZ"), 0o600); err != nil {
			t.Fatal(err)
		}
		var refused *RefusedError
		if err := ScanTree("."); !errors.As(err, &refused) {
			t.Errorf("scan with %s: err = %v", name, err)
		}
		if _, err := Compile(context.Background(), cfg, &stubRunner{object: omfWith(body)}); !errors.As(err, &refused) {
			t.Errorf("compile with %s: err = %v", name, err)
		}
	}
}

// looking is a DirRunner that records what lies at the top of the directory each compile runs in, and then compiles as
// the stub does.
type looking struct {
	stubRunner
	dirs []string
	seen []string
}

func (l *looking) RunEnv(ctx context.Context, name string, args, env []string) ([]byte, error) {
	return l.RunIn(ctx, "", name, args, env)
}

func (l *looking) RunIn(ctx context.Context, dir, name string, args, env []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess(dir, name, args); done {
		return out, nil
	}
	at := dir
	if at == "" {
		at = "."
	}
	entries, err := os.ReadDir(at)
	if err != nil {
		return nil, err
	}
	l.dirs = append(l.dirs, dir)
	for _, e := range entries {
		l.seen = append(l.seen, e.Name())
	}
	return l.stubRunner.RunEnv(ctx, name, args, env)
}

// An original compiler reads more from the directory it runs in than its sources, so it is given one that holds only what
// the scan read.
func TestAnOriginalCompilerSeesOnlyScannedFiles(t *testing.T) {
	cfg := workspace(t, body, "#include \"inc/h.h\"\nint f() { return 0; }\n")
	if err := os.Mkdir("inc", 0o700); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"inc/h.h", "notes.txt", "LICENSE", "tool.cfg", "lib.dll"} {
		if err := os.WriteFile(filepath.FromSlash(name), []byte("\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cfg.CompilerDir = "compiler"
	run := &looking{stubRunner: stubRunner{object: omfWith(body)}}
	if _, err := Compile(context.Background(), cfg, run); err != nil {
		t.Fatal(err)
	}
	if len(run.dirs) != 1 || run.dirs[0] == "" {
		t.Fatalf("the compiler ran in %q, want a directory of its own", run.dirs)
	}
	if want := []string{"f.cpp", "inc"}; !slices.Equal(run.seen, want) {
		t.Errorf("the directory holds %q, want %q", run.seen, want)
	}
	// From another directory a relative compiler folder would no longer be found.
	for _, a := range run.args {
		if v, ok := strings.CutPrefix(a, "-I"); ok && strings.HasSuffix(v, "INCLUDE") && !filepath.IsAbs(v) {
			t.Errorf("the compiler headers are named by the relative path %q", v)
		}
	}
}
