package scaffold

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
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

func TestTheCheckNamesEveryFileThatDiffersAndAMissingOne(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{"site/main.js": "// old\n", "tools/progress.py": "# old\n"} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Remove(filepath.Join(dir, ".githooks", "pre-push")); err != nil {
		t.Fatal(err)
	}
	changed, err := Refresh(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(changed, " "); got != ".githooks/pre-push site/main.js tools/progress.py" {
		t.Fatalf("the check names %q; want the two edited files and the deleted one", got)
	}
	if _, err := os.Stat(filepath.Join(dir, ".githooks", "pre-push")); err == nil {
		t.Fatal("a check wrote a file")
	}
}

func TestARecordedValueThatWouldBreakAnOwnedFileIsRefused(t *testing.T) {
	for name, extra := range map[string]string{
		"a line break in a check":  "extra_checks = [\"make\\nrm\"]\n",
		"an empty check":           "extra_checks = ['']\n",
		"a figure that is unknown": "[basis]\nmain = 'trusted'\n",
		"a basis for no figure":    "[basis]\nothers = 'reproduced'\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "out")
			if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
				t.Fatal(err)
			}
			p := filepath.Join(dir, ".reddington", "scaffold.toml")
			if err := os.WriteFile(p, []byte(read(t, dir, ".reddington/scaffold.toml")+extra), 0o644); err != nil {
				t.Fatal(err)
			}
			if _, err := Refresh(dir, true); err == nil {
				t.Fatal("a record with " + name + " was accepted")
			}
		})
	}
}

func TestAChecksCommandIsWrittenAsAStepOfTheWorkflow(t *testing.T) {
	o := options(t, "msvc-5.0-sp3")
	o.ExtraChecks = []string{"python3 -I tools/check.py --lint", "echo a: b"}
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, o); err != nil {
		t.Fatal(err)
	}
	flow := read(t, dir, ".github/workflows/check.yml")
	for _, want := range []string{"      - run: 'python3 -I tools/check.py --lint'\n", "      - run: 'echo a: b'\n"} {
		if !strings.HasSuffix(flow, want) && !strings.Contains(flow, want) {
			t.Errorf("check.yml lacks %q:\n%s", want, flow)
		}
	}
	if !strings.HasSuffix(flow, "'echo a: b'\n") || strings.Contains(flow, "@@") {
		t.Errorf("the steps come last, each on its own line:\n%s", flow)
	}
	if changed, err := Refresh(dir, true); err != nil || len(changed) != 0 {
		t.Errorf("a project with extra checks is current as written: %v, %v", changed, err)
	}
}

func TestEveryExtraCheckSurvivesAYAMLParse(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	if err := exec.Command(python, "-I", "-c", "import yaml").Run(); err != nil {
		t.Skip("PyYAML is not installed")
	}
	commands := []string{"echo a:", "echo a # b", "echo 'x' \"y\"", "- not a list item", "echo a: b", "it's", "plain command",
		"[x]", "echo \\ done"}
	o := options(t, "msvc-5.0-sp3")
	o.ExtraChecks = commands
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, o); err != nil {
		t.Fatal(err)
	}
	script := "import sys, json, yaml\n" +
		"d = yaml.safe_load(open(sys.argv[1], encoding='utf-8'))\n" +
		"print(json.dumps([s['run'] for s in d['jobs']['check']['steps'] if 'run' in s]))\n"
	b, err := exec.Command(python, "-I", "-c", script, filepath.Join(dir, ".github", "workflows", "check.yml")).CombinedOutput()
	if err != nil {
		t.Fatalf("check.yml does not parse as YAML: %v\n%s", err, b)
	}
	var runs []string
	if err := json.Unmarshal(b, &runs); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if got := runs[len(runs)-len(commands):]; strings.Join(got, "\n") != strings.Join(commands, "\n") {
		t.Errorf("the steps run %q, want %q", got, commands)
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
