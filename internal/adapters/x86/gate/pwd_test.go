package gate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// linkTable stands in for the file system's links: a path at or below a key is rewritten to the same place below the
// value, repeatedly, so a chain of links resolves.
type linkTable map[string]string

func (l linkTable) eval(p string) (string, error) {
	for changed := true; changed; {
		changed = false
		for from, to := range l {
			if p == from || strings.HasPrefix(p, from+string(filepath.Separator)) {
				p = to + p[len(from):]
				changed = true
			}
		}
	}
	return p, nil
}

// guardFixture is a working directory reached through a link (cwdLink -> real), with a link inside it that leads out
// (real/ptr -> outside).
type guardFixture struct {
	real, cwdLink, outside string
}

func newGuardFixture(t *testing.T) guardFixture {
	t.Helper()
	base := t.TempDir()
	f := guardFixture{real: filepath.Join(base, "real"), cwdLink: filepath.Join(base, "link"), outside: filepath.Join(base, "outside")}
	oldEval, oldWd := evalSymlinks, getwd
	t.Cleanup(func() { evalSymlinks, getwd = oldEval, oldWd })
	evalSymlinks = linkTable{f.cwdLink: f.real, filepath.Join(f.real, "ptr"): f.outside}.eval
	return f
}

// assertGuard checks that every spelling of a path in the tree is refused and a path outside is accepted.
func (f guardFixture) assertGuard(t *testing.T, label string) {
	t.Helper()
	inTree := []string{
		filepath.Join(f.real, "inside.toml"), filepath.Join(f.cwdLink, "inside.toml"), "inside.toml",
		filepath.Join(f.real, "ptr", "list.toml"), filepath.Join(f.cwdLink, "ptr", "list.toml"), filepath.Join("ptr", "list.toml"),
	}
	for _, p := range inTree {
		if err := RequireOutsideTree(p); err == nil || !strings.Contains(err.Error(), "inside the scratch tree") {
			t.Errorf("%s: %q passed (err %v)", label, p, err)
		}
	}
	if err := RequireOutsideTree(filepath.Join(f.outside, "list.toml")); err != nil {
		t.Errorf("%s: a file outside the tree was refused: %v", label, err)
	}
}

func TestRequireOutsideTreeDoesNotDependOnWhatGetwdReports(t *testing.T) {
	f := newGuardFixture(t)
	// The working directory is the real directory; Getwd names it by the link when $PWD is valid and by its real path when
	// $PWD is unset or stale. Both must give the same answers.
	for label, wd := range map[string]string{"getwd gives the link": f.cwdLink, "getwd gives the real path": f.real} {
		getwd = func() (string, error) { return wd, nil }
		f.assertGuard(t, label)
	}
}

func TestCheckInsideTreeDoesNotDependOnWhatGetwdReports(t *testing.T) {
	f := newGuardFixture(t)
	for label, wd := range map[string]string{"getwd gives the link": f.cwdLink, "getwd gives the real path": f.real} {
		getwd = func() (string, error) { return wd, nil }
		if err := checkInsideTree("sub/f.cpp"); err != nil {
			t.Errorf("%s: a source in the tree was refused: %v", label, err)
		}
		if err := checkInsideTree(filepath.Join("ptr", "f.cpp")); err == nil || !strings.Contains(err.Error(), "outside the scratch tree") {
			t.Errorf("%s: a source below a link that leaves the tree passed (err %v)", label, err)
		}
	}
}

// TestRequireOutsideTreeAmbientPWD runs against real links where the platform has them, with $PWD set the ways a shell,
// a CI runner or nothing at all may leave it.
func TestRequireOutsideTreeAmbientPWD(t *testing.T) {
	real, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	cwdLink := filepath.Join(t.TempDir(), "cwd")
	symlinkOrSkip(t, real, cwdLink)
	outside := filepath.Join(t.TempDir(), "target.toml")
	if err := os.WriteFile(outside, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	symlinkOrSkip(t, outside, filepath.Join(real, "pointer.toml"))
	t.Chdir(cwdLink)
	for label, pwd := range map[string]string{
		"PWD unset": "", "PWD stale": filepath.Join(os.TempDir(), "no", "such", "dir"), "PWD is the link": cwdLink, "PWD is the real path": real,
	} {
		t.Setenv("PWD", pwd)
		for _, spelled := range []string{filepath.Join(real, "pointer.toml"), filepath.Join(cwdLink, "pointer.toml"), "pointer.toml"} {
			if err := RequireOutsideTree(spelled); err == nil {
				t.Errorf("%s: %s: a link in the tree passed", label, spelled)
			}
		}
	}
}
