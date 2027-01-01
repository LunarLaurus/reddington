package gate

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"reddington/internal/adapters/x86/x86fixture"
	"strings"
	"sync"
	"testing"
)

// dirStub is a DirRunner that stands in for a compiler that sees only its working directory. It holds every compile until
// two are inside it at once, records where each ran, and refuses a compile whose temporary directory another compile
// already used: the collision of two compilers in one directory.
type dirStub struct {
	mu      sync.Mutex
	objects map[string][]byte
	round   *roundBarrier
	starved bool
	// ran holds, per compile, the working directory and the TMP value it was given.
	ran []dirRun
	// tmpSeen maps a temporary directory as the host sees it to the source that used it.
	tmpSeen map[string]string
}

type dirRun struct{ dir, tmp, tmpDir, source string }

func (s *dirStub) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	return s.RunIn(ctx, "", name, args, nil)
}

func (s *dirStub) RunEnv(ctx context.Context, name string, args, env []string) ([]byte, error) {
	return s.RunIn(ctx, "", name, args, env)
}

func (s *dirStub) RunIn(_ context.Context, dir, name string, args, env []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess(dir, name, args); done {
		return out, nil
	}
	src := args[len(args)-1]
	tmp, tmpDir := "", ""
	for _, e := range env {
		if v, ok := strings.CutPrefix(e, "TMP="); ok {
			tmp = v
		}
		if v, ok := strings.CutPrefix(e, "TMPDIR="); ok {
			tmpDir = v
		}
	}
	if s.round != nil && !s.round.arrive() {
		s.mu.Lock()
		s.starved = true
		s.mu.Unlock()
	}
	// The compiler sees only its working directory: the source and the temporary directory are found from it.
	base := dir
	if base == "" {
		base = "."
	}
	if _, err := os.Stat(filepath.Join(base, src)); err != nil {
		return []byte("fatal error C1083: cannot open source file " + src), err
	}
	// A recompiled compiler names its temporary directory on drive D:, which is its working directory; an original one is
	// given the host path, as TMPDIR is. Which kind it is is read from whether the two differ, never from the spelling of
	// the path, which a Windows host's own drive letter could imitate.
	hostTmp := tmp
	if dir != "" && tmp != tmpDir {
		hostTmp = filepath.Join(base, filepath.FromSlash(strings.TrimPrefix(strings.ReplaceAll(tmp, `\`, "/"), "D:/")))
	}
	if info, err := os.Stat(tmpDir); err != nil || !info.IsDir() || !filepath.IsAbs(tmpDir) {
		return []byte("fatal error C1083: cannot open temporary file"), fmt.Errorf("TMPDIR %q is not an existing host directory", tmpDir)
	}
	if info, err := os.Stat(hostTmp); err != nil || !info.IsDir() {
		return []byte("fatal error C1083: cannot open temporary file " + tmp), fmt.Errorf("no temporary directory %q", tmp)
	}
	abs, _ := filepath.Abs(hostTmp)
	s.mu.Lock()
	defer s.mu.Unlock()
	if other, taken := s.tmpSeen[abs]; taken {
		return []byte("fatal error C1083: cannot open temporary file " + tmp), fmt.Errorf("%s and %s share %s", src, other, abs)
	}
	s.tmpSeen[abs] = src
	absDir, _ := filepath.Abs(base)
	s.ran = append(s.ran, dirRun{dir: absDir, tmp: tmp, tmpDir: tmpDir, source: src})
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			if !filepath.IsAbs(p) {
				p = filepath.Join(base, p)
			}
			return nil, os.WriteFile(p, s.objects[src], 0o600)
		}
	}
	return nil, fmt.Errorf("no -o argument in %v", args)
}

// copyEntry stands in for os.Symlink: it copies a file (the entries of the test tree are plain files).
// A tree entry named like the gate's scratch files in another case, or like .git, is never linked into a compile's
// directory: on a file system that folds case it would be the compile's own object, read as compiler output.
func TestLinkTreeSkipsScratchNamesAndGitInAnyCase(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	for _, name := range []string{".X86GATE-OUT.OBJ", ".x86Gate-tmp", ".GIT", "src.cpp"} {
		if err := os.WriteFile(filepath.Join(root, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	saved := linkEntry
	t.Cleanup(func() { linkEntry = saved })
	linkEntry = copyEntry
	if err := linkTree(root, dir); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 || entries[0].Name() != "src.cpp" {
		var names []string
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Fatalf("linked %v, want only src.cpp", names)
	}
}

func copyEntry(target, link string) error {
	data, err := os.ReadFile(target)
	if err != nil {
		return err
	}
	return os.WriteFile(link, data, 0o600)
}

// recompiledWorkspace is listWorkspace with a compiler program that is taken for a recompiled Borland compiler.
func recompiledWorkspace(t *testing.T, n int) (Config, []Function, *dirStub) {
	t.Helper()
	cfg, list, plain := listWorkspace(t, n)
	cfg.CompilerProgram = writeProgram(t, t.TempDir(), "wrapper.sh", []byte("#!/bin/sh\n"))
	cfg.CompilerKind = KindRecompiled
	return cfg, list, &dirStub{objects: plain.objects, tmpSeen: map[string]string{}}
}

func TestTwoRecompiledCompilesAtOnceEachGetTheirOwnWorkingAndTemporaryDirectory(t *testing.T) {
	if err := os.Symlink(".", filepath.Join(t.TempDir(), "probe")); err != nil {
		// A host that cannot make symbolic links (Windows without the privilege) copies the entries instead, which is enough
		// to show where each compile runs.
		saved := linkEntry
		t.Cleanup(func() { linkEntry = saved })
		linkEntry = copyEntry
	}
	cfg, list, stub := recompiledWorkspace(t, 4)
	stub.round = newRoundBarrier(2) // both compiles of a round are inside the runner at the same moment
	for _, r := range RunAll(context.Background(), cfg, list, 2, stub) {
		if r.Err != nil || !r.Verdict.Same {
			t.Fatalf("%s: %+v", r.Function.Name, r)
		}
	}
	if stub.starved {
		t.Fatal("the two compiles never ran at once, so nothing was tested")
	}
	dirs, tmps := map[string]bool{}, map[string]bool{}
	for _, run := range stub.ran {
		dirs[run.dir], tmps[run.tmp] = true, true
		if !strings.HasPrefix(run.tmp, "D:/") {
			t.Errorf("%s: TMP %q is not a path on the compiler's drive D:", run.source, run.tmp)
		}
		if run.tmpDir == run.tmp {
			t.Errorf("%s: TMPDIR %q must be the host path, not the program's form %q", run.source, run.tmpDir, run.tmp)
		}
	}
	if len(stub.ran) != 4 || len(dirs) != 4 {
		t.Errorf("%d compiles ran in %d working directories; want 4 in 4: %+v", len(stub.ran), len(dirs), stub.ran)
	}
	if entries, _ := os.ReadDir("."); len(entries) != 5 { // target.exe, f0..f3.cpp
		t.Errorf("the tree holds %d entries after the run; the scratch directories were not removed", len(entries))
	}
}

func TestACompileOfAnOriginalCompilerRunsOutsideTheTreeWithItsOwnTemporaryDirectory(t *testing.T) {
	cfg, list, stub := recompiledWorkspace(t, 2)
	cfg.CompilerKind = KindOriginal
	for _, r := range RunAll(context.Background(), cfg, list, 2, stub) {
		if r.Err != nil || !r.Verdict.Same {
			t.Fatalf("%s: %+v", r.Function.Name, r)
		}
	}
	here, _ := os.Getwd()
	dirs := map[string]bool{}
	defer func() {
		if len(dirs) != len(stub.ran) {
			t.Errorf("%d compiles ran in %d directories; want one each", len(stub.ran), len(dirs))
		}
	}()
	for _, run := range stub.ran {
		dirs[run.dir] = true
		if run.dir == here {
			t.Errorf("%s ran in the tree, want a directory that holds only what the scan read", run.source)
		}
		if run.tmp != run.tmpDir {
			t.Errorf("%s: TMP %q and TMPDIR %q differ; an original compiler is given the host path for both", run.source,
				run.tmp, run.tmpDir)
		}
	}
	if len(stub.tmpSeen) != 2 {
		t.Errorf("the two compiles shared a temporary directory: %v", stub.tmpSeen)
	}
}
