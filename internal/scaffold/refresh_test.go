package scaffold

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestTheScaffoldRecordsTheValuesItFilledIn(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	s := read(t, dir, ".reddington/scaffold.toml")
	for _, want := range []string{"id = 'game-decomp'", "prefix = 'gm'", "compiler = 'msvc-5.0-sp3'", "exe = 'GAME.EXE'",
		"code_end = '0x40A000'", "sha256 = ['ab12']"} {
		if !strings.Contains(s, want) {
			t.Errorf("scaffold.toml lacks %s:\n%s", want, s)
		}
	}
	changed, err := Refresh(dir, true)
	if err != nil || len(changed) != 0 {
		t.Fatalf("a new project is not current: %v, %v", changed, err)
	}
}

func TestRefreshRewritesOnlyTheTemplatesOwnFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("site/main.js", "// an old page\n")
	write("STATUS.md", "# Status\n\nthe project's own words\n")
	changed, err := Refresh(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(changed, " ") != "site/main.js" {
		t.Fatalf("check reports %v, want only site/main.js", changed)
	}
	if read(t, dir, "site/main.js") != "// an old page\n" {
		t.Fatal("a check wrote a file")
	}
	if _, err := Refresh(dir, false); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(read(t, dir, "site/main.js"), "an old page") {
		t.Error("refresh did not rewrite site/main.js")
	}
	if read(t, dir, "STATUS.md") != "# Status\n\nthe project's own words\n" {
		t.Error("refresh touched STATUS.md, which the project owns")
	}
}

func TestAnEditedValueReachesTheOwnedFiles(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, ".reddington", "scaffold.toml")
	body := strings.Replace(read(t, dir, ".reddington/scaffold.toml"), "title = 'Game'", "title = 'Game Deluxe'", 1)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if changed, err := Refresh(dir, false); err != nil || strings.Join(changed, " ") != "site/index.html" {
		t.Fatalf("changed %v, %v; want site/index.html", changed, err)
	}
	if !strings.Contains(read(t, dir, "site/index.html"), "Game Deluxe") {
		t.Error("the new title is not on the page")
	}
}

func TestRefreshNeedsTheRecordedValues(t *testing.T) {
	if _, err := Refresh(t.TempDir(), true); err == nil {
		t.Fatal("a folder without .reddington/scaffold.toml was refreshed")
	}
}

func TestANewProjectPassesItsOwnPublicCheck(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".githooks/pre-commit", ".githooks/pre-push", ".githooks/commit-msg",
		".githooks/private-guard.sh", ".github/workflows/check.yml", "tools/public_check.py"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Errorf("%s was not written", name)
		}
	}
	if !strings.Contains(read(t, dir, ".gitignore"), "/.public-check-local") {
		t.Error(".gitignore does not keep the private pattern file out")
	}
	out, err := exec.Command(python, "-I", filepath.Join(dir, "tools", "public_check.py"), "--dir", dir).CombinedOutput()
	if err != nil {
		t.Fatalf("public_check.py --dir on a new project: %v\n%s", err, out)
	}
}

func TestThePublicCheckRefusesAGameFileByItsRecordedHash(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	game := []byte("not an executable, but the game's file all the same")
	sum := sha256.Sum256(game)
	p := filepath.Join(dir, ".reddington", "scaffold.toml")
	body := strings.Replace(read(t, dir, ".reddington/scaffold.toml"), "sha256 = ['ab12']",
		"sha256 = ['ab12', '"+hex.EncodeToString(sum[:])+"']", 1)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "notes.txt"), game, 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(python, "-I", filepath.Join(dir, "tools", "public_check.py"), "--dir", dir).CombinedOutput()
	if err == nil {
		t.Fatalf("a file with a recorded game hash passed:\n%s", out)
	}
}
