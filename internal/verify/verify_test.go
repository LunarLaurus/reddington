package verify

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type fakeRunner struct {
	calls  int
	stdout string
	stderr string
	err    error
}

func (f *fakeRunner) Run(dir, command string, env []string) (string, string, error) {
	f.calls++
	return f.stdout, f.stderr, f.err
}

type memoryCache struct {
	entries map[string]CacheEntry
}

func (m *memoryCache) Get(key string) (CacheEntry, bool) {
	e, ok := m.entries[key]
	return e, ok
}

func (m *memoryCache) Put(key string, e CacheEntry) {
	m.entries[key] = e
}

func baseInput(t *testing.T) Input {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "src.c"), []byte("int main(void){return 0;}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	toolchain := filepath.Join(dir, "tools")
	if err := os.MkdirAll(toolchain, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(toolchain, "cc"), []byte("compiler"), 0o755); err != nil {
		t.Fatal(err)
	}
	return Input{
		ProjectID:        "bh",
		ConfigHash:       "aabbccdd11223344",
		JobKey:           "job-1",
		RowKey:           "row-1",
		BaseDir:          dir,
		Patch:            map[string][]byte{"src.c": []byte("int main(void){return 1;}\n")},
		VerifyCommand:    "make verify",
		ToolchainDir:     toolchain,
		ToolchainSHA256:  HashDir(toolchain),
		ContributorMatch: true,
	}
}

func TestHashDirIsDeterministic(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "b"), []byte("two"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a"), []byte("one"), 0o644); err != nil {
		t.Fatal(err)
	}
	first := HashDir(dir)
	if first == "" || len(first) != 64 {
		t.Fatalf("HashDir = %q", first)
	}
	if second := HashDir(dir); second != first {
		t.Fatalf("HashDir not deterministic: %q vs %q", first, second)
	}
}

func TestHashDirDetectsChangedToolchain(t *testing.T) {
	dir := t.TempDir()
	bin := filepath.Join(dir, "cc")
	if err := os.WriteFile(bin, []byte("v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	before := HashDir(dir)
	if err := os.WriteFile(bin, []byte("v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if after := HashDir(dir); after == before {
		t.Fatal("toolchain change did not change hash")
	}
}

func TestClaimRequiresRealVerification(t *testing.T) {
	in := baseInput(t)
	runner := &fakeRunner{stdout: "ok"}
	v := New(runner, nil)
	verdict, err := v.Verify(in)
	if err != nil {
		t.Fatal(err)
	}
	if !verdict.Accepted {
		t.Fatalf("verdict = %+v, want accepted", verdict)
	}
	if runner.calls != 1 {
		t.Fatalf("runner called %d times, want 1", runner.calls)
	}
}

func TestCachedPositiveIsNeverTrusted(t *testing.T) {
	in := baseInput(t)
	runner := &fakeRunner{stdout: "ok"}
	cache := &memoryCache{entries: make(map[string]CacheEntry)}
	key := CacheKey(in)
	cache.Put(key, CacheEntry{InputHash: InputHash(in), Accepted: true, Reason: "cached match"})
	v := New(runner, cache)
	verdict, err := v.Verify(in)
	if err != nil {
		t.Fatal(err)
	}
	if !verdict.Accepted {
		t.Fatalf("verdict = %+v", verdict)
	}
	if verdict.Reason == "cached match" {
		t.Fatal("cached positive verdict was trusted")
	}
	if runner.calls != 1 {
		t.Fatalf("runner called %d times, want a real rebuild", runner.calls)
	}
}

func TestCachedNegativeReusedOnlyWithSameInputHash(t *testing.T) {
	in := baseInput(t)
	cache := &memoryCache{entries: make(map[string]CacheEntry)}
	cache.Put(CacheKey(in), CacheEntry{InputHash: InputHash(in), Accepted: false, Reason: "regression"})
	runner := &fakeRunner{}
	v := New(runner, cache)
	if _, err := v.Verify(in); err != nil {
		t.Fatal(err)
	}
	if runner.calls != 0 {
		t.Fatalf("runner called %d times, want cached rejection", runner.calls)
	}
	stale := in
	stale.Patch = map[string][]byte{"src.c": []byte("int main(void){return 2;}\n")}
	if _, err := v.Verify(stale); err != nil {
		t.Fatal(err)
	}
	if runner.calls != 1 {
		t.Fatalf("stale cached verdict was reused: runner calls %d", runner.calls)
	}
}

func TestFailClosedOnMissingFields(t *testing.T) {
	base := baseInput(t)
	cases := map[string]func(*Input){
		"empty project":      func(i *Input) { i.ProjectID = "" },
		"empty config hash":  func(i *Input) { i.ConfigHash = "" },
		"empty job key":      func(i *Input) { i.JobKey = "" },
		"empty verify cmd":   func(i *Input) { i.VerifyCommand = "" },
		"no patch":           func(i *Input) { i.Patch = nil },
		"bad toolchain hash": func(i *Input) { i.ToolchainSHA256 = "deadbeef" },
		"missing toolchain":  func(i *Input) { i.ToolchainDir = filepath.Join(i.BaseDir, "nope") },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := base
			mutate(&in)
			v := New(&fakeRunner{}, nil)
			verdict, err := v.Verify(in)
			if err == nil {
				t.Fatalf("expected error, got verdict %+v", verdict)
			}
			if verdict.Accepted {
				t.Fatal("failed closed check produced accepted verdict")
			}
		})
	}
}

func TestBuildFailureRejects(t *testing.T) {
	in := baseInput(t)
	runner := &fakeRunner{err: errors.New("exit status 2")}
	v := New(runner, nil)
	verdict, err := v.Verify(in)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Accepted {
		t.Fatalf("build failure accepted: %+v", verdict)
	}
}

func TestCommandRunnerExecutesRealCommand(t *testing.T) {
	dir := t.TempDir()
	r := CommandRunner{}
	stdout, _, err := r.Run(dir, filepath.Join(dir, "missing-command"), nil)
	if err == nil {
		t.Fatalf("expected error, stdout=%q", stdout)
	}
}
