package publiccheck

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The secret-like strings are joined from pieces, so this file holds none that a scanner would take for a real one.
var (
	token  = "ghp" + "_" + strings.Repeat("a", 36)
	awsKey = "AKIA" + strings.Repeat("C", 16)
)

func write(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	path := filepath.Join(dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

func checkDir(t *testing.T, root, dir string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := Run(Options{Dir: dir, Root: root}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func TestEachKindOfFileIsNamedWithoutTheMatchedText(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	iso := make([]byte, 0x8100)
	copy(iso[0x8001:], "CD001")
	write(t, dir, "a.exe", append([]byte("MZ"), make([]byte, 100)...))
	write(t, dir, "k.pem", []byte("text"))
	write(t, dir, "p.bin", []byte{0, 1, 2})
	write(t, dir, "z.dat", append([]byte("PK\x03\x04"), make([]byte, 20)...))
	write(t, dir, "disc.dat", iso)
	write(t, dir, "sub/deep/secret.txt", []byte("x\n-----BEGIN RSA PRIVATE KEY-----\n"+token+"\n"+awsKey+"\n"))
	write(t, dir, "home.txt", []byte("see /home/someone/x\n"))
	write(t, dir, "clean.txt", []byte("nothing to see\n"))
	code, out, errText := checkDir(t, root, dir)
	if code != ExitFindings || errText != "" {
		t.Fatalf("exit %d, stderr %q", code, errText)
	}
	for _, want := range []string{
		"a.exe: file type .exe", "a.exe: DOS or Windows executable", "k.pem: file type .pem", "p.bin: binary file",
		"z.dat: zip archive", "disc.dat: ISO disc image", "home.txt: home folder path, line 1",
		"sub/deep/secret.txt: private key, line 2", "sub/deep/secret.txt: GitHub token, line 3",
		"sub/deep/secret.txt: AWS key, line 4", "checked 8 files, 11 findings",
	} {
		if !strings.Contains(strings.ReplaceAll(out, `\`, "/"), want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, token) || strings.Contains(out, awsKey) {
		t.Errorf("the output holds the matched text:\n%s", out)
	}
	if strings.Contains(out, "clean.txt") {
		t.Errorf("a clean file was named:\n%s", out)
	}
}

// priv is the first part of a private address, kept apart so that no whole address stands in this file.
const priv = "10"

func TestAPrivateAddressNeedsNoDigitOrDotNextToIt(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	cases := map[string]bool{
		"a " + priv + ".1.2.3 b\n": true,
		"x192" + ".168.0.1y\n":     true,
		"172" + ".16.5.6\n":        true,
		"1" + priv + ".1.2.3\n":    false,
		priv + ".1.2.3.4\n":        false,
		priv + ".1.2.3456\n":       false,
		"172" + ".32.0.1\n":        false,
		"version 1.10.1.2\n":       false,
	}
	n := 0
	for text, wantFinding := range cases {
		n++
		name := string(rune('a'+n)) + ".txt"
		write(t, dir, name, []byte(text))
		_, out, _ := checkDir(t, root, dir)
		if got := strings.Contains(out, name+": private IP address"); got != wantFinding {
			t.Errorf("%q: finding = %v, want %v", text, got, wantFinding)
		}
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestAListingNeedsTenLines(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	line := func(i int) string { return "00401" + string(rune('0'+i%10)) + "00: 55 8b ec 83 ec 10\n" }
	var nine, ten strings.Builder
	for i := 0; i < 10; i++ {
		if i < 9 {
			nine.WriteString(line(i))
		}
		ten.WriteString(line(i))
	}
	write(t, dir, "nine.txt", []byte(nine.String()))
	write(t, dir, "ten.txt", []byte(ten.String()))
	_, out, _ := checkDir(t, root, dir)
	if strings.Contains(out, "nine.txt") || !strings.Contains(out, "ten.txt: looks like a disassembly or hex listing (10 lines)") {
		t.Fatalf("output:\n%s", out)
	}
}

func TestTheGamesHashesAndTheLocalPatternsComeFromTheProject(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	game := []byte("ORIGINAL GAME BYTES\n")
	other := []byte("OTHER\n")
	sum, sum2 := sha256.Sum256(game), sha256.Sum256(other)
	write(t, root, "target.json", []byte(`{"sha256": "`+strings.ToUpper(hex.EncodeToString(sum[:]))+`"}`))
	write(t, root, ".reddington/scaffold.toml", []byte(`sha256 = ["`+hex.EncodeToString(sum2[:])+`"]`+"\n"))
	write(t, root, ".public-check-local", []byte("# private\nInternal-Widget-Host\n\n"))
	write(t, dir, "game.txt", game)
	write(t, dir, "other.txt", other)
	write(t, dir, "host.txt", []byte("the internal-widget-host machine\n"))
	_, out, _ := checkDir(t, root, dir)
	for _, want := range []string{"game.txt: this is the original exe", "other.txt: this is the original exe",
		"host.txt: private pattern, line 1"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}

func TestAFolderWithNothingInItIsNotChecked(t *testing.T) {
	root := t.TempDir()
	code, out, errText := checkDir(t, root, t.TempDir())
	if code != ExitCannot || !strings.Contains(out, "checked 0 files, 0 findings") || !strings.Contains(errText, "nothing was checked") {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errText)
	}
	code, _, errText = checkDir(t, root, filepath.Join(root, "missing"))
	if code != ExitCannot || !strings.Contains(errText, "no folder") {
		t.Fatalf("a missing folder: exit %d, stderr %q", code, errText)
	}
}

func TestACarriageReturnInATextFileIsAFindingThatNamesTheFileAndTheLine(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, dir, "crlf.txt", []byte("one\r\ntwo\r\nthree\n"))
	write(t, dir, "sub/lone.cpp", []byte("a\nb\rc\n"))
	write(t, dir, "lf.txt", []byte("one\ntwo\n"))
	write(t, dir, "image.dat", []byte("\x00binary\r\nwith a CR\r\n")) // a binary file is not text: only the binary rule speaks
	code, out, _ := checkDir(t, root, dir)
	out = strings.ReplaceAll(out, `\`, "/")
	if code != ExitFindings {
		t.Fatalf("exit %d\n%s", code, out)
	}
	for _, want := range []string{
		"crlf.txt: carriage return in the text, line 1 (2 lines have one): line ends must be LF alone",
		"sub/lone.cpp: carriage return in the text, line 2 (1 lines have one): line ends must be LF alone",
		"image.dat: binary file", "checked 4 files, 3 findings",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
	if strings.Contains("\n"+out, "\nlf.txt") || strings.Contains(out, "image.dat: carriage") {
		t.Errorf("a clean or binary file was named for a CR:\n%s", out)
	}
	// The line is the one the first CR is on, and no byte of the file is printed.
	if strings.Contains(out, "three") || strings.Contains(out, "two") || strings.Contains(out, "with a CR") {
		t.Errorf("the output holds the content:\n%s", out)
	}
}

func TestACleanFolderExitsZero(t *testing.T) {
	root, dir := t.TempDir(), t.TempDir()
	write(t, dir, "ok.txt", []byte("hello\n"))
	if code, out, _ := checkDir(t, root, dir); code != ExitClean || !strings.Contains(out, "checked 1 files, 0 findings") {
		t.Fatalf("exit %d, stdout %q", code, out)
	}
}

func gitIn(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...) //nolint:gosec // G204: a test running git
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func gitOut(t *testing.T, dir string, args ...string) string {
	t.Helper()
	out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).Output() //nolint:gosec // G204: a test running git
	if err != nil {
		t.Fatalf("git %v: %v", args, err)
	}
	return strings.TrimSpace(string(out))
}

// The files of the tree must have LF line ends, but a blob committed long ago with CRLF cannot be changed: the history check
// leaves line ends alone.
func TestLineEndsAreCheckedInTheIndexAndTheStagedFilesButNotInTheHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	gitIn(t, repo, "config", "core.autocrlf", "false") // Git for Windows would stage the CRLF file with LF alone
	write(t, repo, "old.txt", []byte("one\r\ntwo\r\n"))
	write(t, repo, "fine.txt", []byte("fine\n"))
	gitIn(t, repo, "add", "-A")
	tree := gitOut(t, repo, "write-tree")
	gitIn(t, repo, "update-ref", "refs/tags/snapshot", tree)

	run := func(opt Options) (int, string) {
		opt.Root, opt.Repo = repo, repo
		var stdout, stderr bytes.Buffer
		return Run(opt, &stdout, &stderr), stdout.String()
	}
	for name, opt := range map[string]Options{"index": {}, "staged": {Staged: true}} {
		code, out := run(opt)
		if code != ExitFindings || !strings.Contains(out, "old.txt: carriage return in the text, line 1 (2 lines have one)") ||
			strings.Contains(out, "fine.txt") {
			t.Errorf("%s: exit %d\n%s", name, code, out)
		}
	}
	if code, out := run(Options{History: true}); code != ExitClean || strings.Contains(out, "carriage return") {
		t.Errorf("history without a commit: exit %d\n%s", code, out)
	}
}

// --history is the check a project's CI runs. It leaves the old blobs alone but applies the line-end rule to the files of the
// commit that is checked out, so a change that adds or keeps a CRLF file fails, and one that removes it passes.
func TestHistoryChecksTheLineEndsOfTheCheckedOutTreeAndNotOfOldBlobs(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	// The test's own identity, so it runs on a machine with none configured (a CI runner), and no line-end conversion,
	// which Git for Windows turns on by default and which would commit the CRLF files below with LF alone.
	gitIn(t, repo, "config", "user.name", "publiccheck test")
	gitIn(t, repo, "config", "user.email", "publiccheck-test@example.invalid")
	gitIn(t, repo, "config", "core.autocrlf", "false")
	run := func() (int, string) {
		var stdout, stderr bytes.Buffer
		return Run(Options{History: true, Root: repo, Repo: repo}, &stdout, &stderr), stdout.String()
	}
	commit := func(message string) { gitIn(t, repo, "commit", "-q", "-m", message) }

	write(t, repo, "old.txt", []byte("one\r\ntwo\r\n"))
	write(t, repo, "fine.txt", []byte("fine\n"))
	gitIn(t, repo, "add", "-A")
	commit("add files")
	if code, out := run(); code != ExitFindings || !strings.Contains(out, "old.txt: carriage return in the text, line 1 (2 lines have one)") ||
		strings.Contains(out, "fine.txt") {
		t.Fatalf("HEAD holds a CRLF file: exit %d\n%s", code, out)
	}

	gitIn(t, repo, "rm", "-q", "old.txt")
	commit("remove the CRLF file")
	if code, out := run(); code != ExitClean || strings.Contains(out, "carriage return") {
		t.Fatalf("the old commit has the CRLF blob and HEAD does not: exit %d\n%s", code, out)
	}

	write(t, repo, "new.cpp", []byte("int a;\r\nint b;\r\n"))
	write(t, repo, "image.bin", []byte("\x00\r\n\r\n"))
	gitIn(t, repo, "add", "-A")
	commit("add another")
	code, out := run()
	if code != ExitFindings || !strings.Contains(out, "new.cpp: carriage return in the text, line 1 (2 lines have one)") ||
		strings.Contains(out, "image.bin: carriage") || strings.Count(out, "carriage return") != 1 {
		t.Fatalf("HEAD holds a CRLF file again: exit %d\n%s", code, out)
	}
	if !strings.Contains(out, "checked ") {
		t.Fatalf("no count line:\n%s", out)
	}
}

func TestTheGitModesReadTheIndexTheStagedFilesAndTheHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git is not installed")
	}
	repo := t.TempDir()
	gitIn(t, repo, "init", "-q")
	write(t, repo, "committed.txt", []byte(awsKey+"\n"))
	write(t, repo, "fine.txt", []byte("fine\n"))
	gitIn(t, repo, "add", "-A")
	// The history is a tag on a tree, so no commit (and no author) is needed: the blobs are reachable all the same.
	tree := gitOut(t, repo, "write-tree")
	gitIn(t, repo, "update-ref", "refs/tags/snapshot", tree)
	write(t, repo, "staged.txt", []byte(token+"\n"))
	write(t, repo, "untracked.txt", []byte(token+"\n"))
	gitIn(t, repo, "add", "staged.txt")

	run := func(opt Options) (int, string) {
		opt.Root, opt.Repo = repo, repo
		var stdout, stderr bytes.Buffer
		return Run(opt, &stdout, &stderr), stdout.String()
	}
	code, out := run(Options{})
	if code != ExitFindings || !strings.Contains(out, "committed.txt: AWS key") || !strings.Contains(out, "staged.txt: GitHub token") ||
		strings.Contains(out, "untracked.txt") || !strings.Contains(out, "checked 3 files, 2 findings") {
		t.Fatalf("index: exit %d\n%s", code, out)
	}
	code, out = run(Options{Staged: true})
	// With no commit every indexed file counts as staged; the file that was never added does not.
	if code != ExitFindings || strings.Contains(out, "untracked.txt") || !strings.Contains(out, "staged.txt: GitHub token") ||
		!strings.Contains(out, "checked 3 files, 2 findings") {
		t.Fatalf("staged: exit %d\n%s", code, out)
	}
	code, out = run(Options{History: true})
	for _, want := range []string{"committed.txt [", ": AWS key, line 1",
		"names and addresses in the history (publishing makes these public):"} {
		if !strings.Contains(out, want) {
			t.Errorf("history: missing %q in:\n%s", want, out)
		}
	}
	if code != ExitFindings {
		t.Errorf("history: exit %d", code)
	}
}
