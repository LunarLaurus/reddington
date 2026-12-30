package scaffold

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var oldScripts = []string{"tools/function_list.py", "tools/progress.py", "tools/public_check.py",
	"tools/publish_pages.py"}

// olderProject is a project as an earlier version left it: the retired scripts are present and recorded.
func olderProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-6.0-8168")); err != nil {
		t.Fatal(err)
	}
	recorded := parseWritten([]byte(read(t, dir, WrittenFile)))
	for _, name := range oldScripts {
		putFiles(t, dir, map[string]string{name: "# " + name + "\n"})
		recorded[name] = contentHash([]byte("# " + name + "\n"))
	}
	putFiles(t, dir, map[string]string{WrittenFile: string(marshalWritten(recorded))})
	return dir
}

func there(dir, name string) bool {
	_, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name)))
	return err == nil
}

// A record from before versions lists its other programs, and each had its own progress script.
func TestARefreshStillSortsTheScriptOfAnOldProgram(t *testing.T) {
	const script = "programs/ex/tools/progress.py"
	earlier, err := history.ReadFile("history/tools__progress.py/1ab389b861c9.old")
	if err != nil {
		t.Fatal(err)
	}
	old := oldProgram{Prefix: "ex", Exe: "EXPANSION.EXE", CodeEnd: "0x406000"}
	filled, err := fill(map[string][]byte{"tools/progress.py": earlier}, old.values())
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		content         string
		recorded, stays bool
	}{
		"as recorded":            {"# as written\n", true, false},
		"as an earlier template": {string(filled["tools/progress.py"]), false, false},
		"changed by a person":    {"# mine\n", false, true},
	} {
		dir := filepath.Join(t.TempDir(), "out")
		if _, err := Write(dir, options(t, "msvc-6.0-8168")); err != nil {
			t.Fatal(err)
		}
		putFiles(t, dir, map[string]string{script: c.content, RecordFile: read(t, dir, RecordFile) +
			"\n[[program]]\ntitle = 'The Expansion'\nexe = 'EXPANSION.EXE'\nprefix = 'ex'\ncode_end = '0x406000'\n"})
		if c.recorded {
			recorded := parseWritten([]byte(read(t, dir, WrittenFile)))
			recorded[script] = contentHash([]byte(c.content))
			putFiles(t, dir, map[string]string{WrittenFile: string(marshalWritten(recorded))})
		}
		changed, err := Refresh(dir, false)
		if err != nil {
			t.Fatal(err)
		}
		if there(dir, script) != c.stays || slices.Contains(changed, script) == c.stays {
			t.Errorf("%s: present %v, changed %v", name, there(dir, script), changed)
		}
	}
}

func TestARefreshRemovesTheScriptsReddingtonWrote(t *testing.T) {
	dir := olderProject(t)
	for _, check := range []bool{true, false} {
		res, err := RefreshUntouched(dir, check)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(res.Removed, oldScripts) || len(res.Held) != 0 {
			t.Fatalf("check=%v: %+v", check, res)
		}
		for _, name := range oldScripts {
			if there(dir, name) != check {
				t.Errorf("check=%v: %s present: %v", check, name, there(dir, name))
			}
		}
	}
	if s := read(t, dir, WrittenFile); strings.Contains(s, ".py") {
		t.Errorf("the record still lists a script:\n%s", s)
	}
	if res, err := RefreshUntouched(dir, false); err != nil || len(res.Removed)+len(res.Changed) != 0 {
		t.Errorf("a second refresh: %+v %v", res, err)
	}
}

func TestAnEditedScriptStaysWithWhatRunsIt(t *testing.T) {
	dir := olderProject(t)
	// The workflow as the older version wrote it, so that it is Reddington's to write again.
	recorded := parseWritten([]byte(read(t, dir, WrittenFile)))
	const flow = ".github/workflows/check.yml"
	old := "run: python3 -I tools/progress.py\nrun: python3 -I tools/function_list.py\n"
	recorded[flow] = contentHash([]byte(old))
	putFiles(t, dir, map[string]string{flow: old, "tools/progress.py": "mine\n", WrittenFile: string(marshalWritten(recorded))})
	res, err := RefreshUntouched(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Kept, "tools/progress.py") || !slices.Contains(res.Held, flow) || read(t, dir, flow) != old {
		t.Fatalf("an edited counter keeps the workflow that runs it: %+v", res)
	}
	// What the kept workflow still names stays too.
	if !slices.Contains(res.Held, "tools/function_list.py") || !there(dir, "tools/function_list.py") {
		t.Errorf("function_list.py is named by the kept workflow: %+v", res)
	}
	if !slices.Contains(res.Removed, "tools/publish_pages.py") {
		t.Errorf("publish_pages.py is named by nothing that stays: %+v", res)
	}
}

func TestAScriptAProjectsOwnFileNamesStays(t *testing.T) {
	dir := olderProject(t)
	putFiles(t, dir, map[string]string{"tools/next.py": "load('progress.py')\n"})
	res, err := RefreshUntouched(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(res.Held, "tools/progress.py") || !there(dir, "tools/progress.py") || res.HeldFor != "tools/next.py" {
		t.Errorf("%+v", res)
	}
}

func TestAForcedRefreshRemovesOnlyUneditedScripts(t *testing.T) {
	dir := olderProject(t)
	putFiles(t, dir, map[string]string{"tools/public_check.py": "mine\n"})
	want := []string{"tools/function_list.py", "tools/progress.py", "tools/publish_pages.py"}
	for _, check := range []bool{true, false} {
		changed, err := Refresh(dir, check)
		if err != nil || !slices.Equal(changed, want) {
			t.Fatalf("check=%v: %v %v", check, changed, err)
		}
	}
	if !there(dir, "tools/public_check.py") || !strings.Contains(read(t, dir, WrittenFile), "tools/public_check.py") {
		t.Error("an edited script and its record line must stay")
	}
}

// TestTheHookRefusesACommitWithoutReddington runs the scaffolded pre-commit hook with nothing on PATH.
func TestTheHookRefusesACommitWithoutReddington(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("sh is not installed")
	}
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(sh, filepath.Join(dir, ".githooks", "pre-commit")) //nolint:gosec // G204: the hook the test wrote
	cmd.Env = []string{"PATH=" + t.TempDir()}
	out, err := cmd.CombinedOutput()
	if err == nil || !strings.Contains(string(out), "reddington is not installed") {
		t.Fatalf("the hook did not refuse: %v\n%s", err, out)
	}
}
