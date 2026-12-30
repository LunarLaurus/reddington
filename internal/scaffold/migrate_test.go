package scaffold

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/layout"
)

// commit makes dir a git checkout with everything in it committed.
func commit(t *testing.T, dir string) {
	t.Helper()
	for _, args := range [][]string{{"init", "-q"}, {"add", "-A"},
		{"-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "--no-verify", "-m", "start"}} {
		if out, err := exec.Command("git", append([]string{"-C", dir}, args...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v\n%s", args, err, out)
		}
	}
}

func migrationProject(t *testing.T) string {
	t.Helper()
	dir := fixtureProject(t, "msvc", "Fixture Ant", "fa", 0x9000, []uint32{0x401000, 0x401040})
	putFiles(t, dir, map[string]string{
		"include/ant.h":       "#pragma once\n",
		"src/fa_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=64\nvoid f() {}\n",
		".reddington/modules.toml": "target = 'ANT.EXE'\n\n[[module]]\nfile = '" + "TARGET" + "'\nkind = 'game'\n" +
			"tables = 'tables'\nsources = 'src/fa_*.cpp'\n",
		"tables/queue.csv": "address\n",
	})
	// The fixture's hash is a stand-in: a version's file records the whole one. The module of the record's own program
	// carries its exe.
	record := strings.Replace(read(t, dir, RecordFile), "ab12", strings.Repeat("a", 64), 1)
	putFiles(t, dir, map[string]string{RecordFile: record})
	_, after, found := strings.Cut(record, "\nexe = '")
	if !found {
		t.Fatalf("no exe in the record:\n%s", record)
	}
	exe, _, _ := strings.Cut(after, "'")
	modules := strings.Replace(read(t, dir, ".reddington/modules.toml"), "TARGET", exe, 1)
	putFiles(t, dir, map[string]string{".reddington/modules.toml": modules})
	if _, errs, code := toolIn(t, dir, "function-list", "--write"); code != 0 {
		t.Fatalf("function-list: exit %d\n%s", code, errs)
	}
	return dir
}

func TestMigrateMovesOneProgramAndASecondRunDoesNothing(t *testing.T) {
	dir := migrationProject(t)
	commit(t, dir)
	moved, err := Migrate(dir)
	if err != nil || len(moved) == 0 {
		t.Fatalf("%v %v", moved, err)
	}
	for name, want := range map[string]string{
		"targets/base/fa/functions.toml":      `source = "targets/base/fa/src/fa_00401000.cpp"`,
		"targets/base/modules.toml":           "sources = 'targets/base/fa/src/fa_*.cpp'",
		RecordFile:                            "shared_include = 'include'",
		"targets/base/fa/src/fa_00401000.cpp": "MATCH",
	} {
		if got := read(t, dir, name); !strings.Contains(got, want) {
			t.Errorf("%s has no %q:\n%s", name, want, got)
		}
	}
	for _, gone := range []string{"src", "tables", "ghidra_functions.txt", ".reddington/functions.toml", ".reddington/modules.toml"} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(gone))); err == nil {
			t.Errorf("%s is still at the root", gone)
		}
	}
	if _, errs, code := toolIn(t, dir, "function-list", "--check"); code != 0 {
		t.Errorf("function-list after the move: exit %d\n%s", code, errs)
	}
	if _, err := os.Stat(filepath.Join(dir, "orig", "README.md")); err != nil {
		t.Errorf("the committed note of orig moved: %v", err)
	}
	if again, err := Migrate(dir); err != nil || again != nil {
		t.Fatalf("a second run: %v %v", again, err)
	}
}

// addOldProgram adds a second program of the old layout, with its own folder under programs.
func TestMigrateKeepsTheTitleOfTheRecordsOwnProgram(t *testing.T) {
	dir := migrationProject(t)
	putFiles(t, dir, map[string]string{RecordFile: "target_title = 'The Ant Game'\n" + read(t, dir, RecordFile)})
	commit(t, dir)
	if _, err := Migrate(dir); err != nil {
		t.Fatal(err)
	}
	got := read(t, dir, RecordFile)
	var r layout.Record
	if err := toml.Unmarshal([]byte(got), &r); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(got, "target_title") || r.Versions[0].Files[0].Title != "The Ant Game" {
		t.Fatalf("the record:\n%s", got)
	}
}

func TestMigrateMovesOneProgramsClaimsConfigAndLinkOrder(t *testing.T) {
	dir := migrationProject(t)
	putFiles(t, dir, map[string]string{
		"claims/0x00401000.txt": "state: claimed\nwho: ann\nfile: src/fa_00401000.cpp\n",
		"config/link_names.txt": "# none\n",
		"link.order":            "fa_00401000.cpp\n",
	})
	commit(t, dir)
	if _, err := Migrate(dir); err != nil {
		t.Fatal(err)
	}
	const own = "targets/base/fa/"
	if got := read(t, dir, own+"claims/0x00401000.txt"); !strings.Contains(got, "file: "+own+"src/fa_00401000.cpp") {
		t.Errorf("the claim:\n%s", got)
	}
	read(t, dir, own+"config/link_names.txt")
	read(t, dir, own+"link.order")
}

func TestMigrateRefusesClaimsOfSeveralPrograms(t *testing.T) {
	dir := migrationProject(t)
	addOldProgram(t, dir)
	putFiles(t, dir, map[string]string{"link.order": "a.cpp\n"})
	commit(t, dir)
	if _, err := Migrate(dir); err == nil || !strings.Contains(err.Error(), "link.order") {
		t.Fatalf("err = %v", err)
	}
}

func addOldProgram(t *testing.T, dir string) {
	t.Helper()
	record := read(t, dir, RecordFile)
	_, after, _ := strings.Cut(record, "\ncode_end = '")
	end, _, _ := strings.Cut(after, "'")
	record = strings.Replace(record, strings.Repeat("a", 64)+"'", strings.Repeat("a", 64)+"', '"+strings.Repeat("b", 64)+"'", 1)
	record += "\n[[program]]\ntitle = 'Expansion'\nexe = 'LOA.EXE'\nprefix = 'loa'\ncompiler = 'msvc-6.0-8168'\nflags = '/O1'\n" +
		"code_end = '" + end + "'\n"
	putFiles(t, dir, map[string]string{
		RecordFile:                          record,
		"programs/loa/ghidra_functions.txt": read(t, dir, "ghidra_functions.txt"),
		"programs/loa/src/loa_00401000.cpp": "// 0x00401000 MATCH flags=/O1 size=64\nvoid g() {}\n",
		".reddington/modules.toml": read(t, dir, ".reddington/modules.toml") +
			"\n[[module]]\nfile = 'LOA.EXE'\nkind = 'game'\nsources = 'programs/loa/src/*.cpp'\n",
	})
	if _, errs, code := toolIn(t, dir, "function-list", "--write", "--src", "programs/loa/src", "--out",
		"programs/loa/.reddington/functions.toml", "--prefix", "loa"); code != 0 {
		t.Fatalf("function-list: exit %d\n%s", code, errs)
	}
}

func TestMigrateMovesTwoProgramsAndStatusAgrees(t *testing.T) {
	dir := migrationProject(t)
	addOldProgram(t, dir)
	commit(t, dir)
	if _, err := Migrate(dir); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"function-list", "--check"}, {"progress", "--check"}} {
		if out, errs, code := toolIn(t, dir, args...); code != 0 {
			t.Errorf("%v: exit %d\n%s%s\n%s", args, code, out, errs, read(t, dir, "STATUS.md"))
		}
	}
	if got := read(t, dir, "targets/base/loa/functions.toml"); !strings.Contains(got, `"targets/base/loa/src/loa_00401000.cpp"`) {
		t.Errorf("the second program's list:\n%s", got)
	}
	if _, err := os.Stat(filepath.Join(dir, "programs")); err == nil {
		t.Error("programs is still there")
	}
}

func TestMigrateUndoesAMoveThatFails(t *testing.T) {
	dir := migrationProject(t)
	addOldProgram(t, dir)
	if err := os.Remove(filepath.Join(dir, "STATUS.md")); err != nil {
		t.Fatal(err)
	}
	commit(t, dir)
	// git does not see an empty folder, and STATUS.md cannot be read as one: the run fails after everything moved.
	if err := os.Mkdir(filepath.Join(dir, "STATUS.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Migrate(dir); err == nil {
		t.Fatal("the run did not fail")
	}
	out, err := exec.Command("git", "-C", dir, "status", "--porcelain").Output()
	if err != nil || len(out) != 0 {
		t.Fatalf("the tree is not as it was: %v\n%s", err, out)
	}
}

func TestMigrateRefusesAndChangesNothing(t *testing.T) {
	for name, c := range map[string]struct {
		files     map[string]string
		committed bool
		want      string
	}{
		"uncommitted changes": {map[string]string{"notes.txt": "new"}, false, "uncommitted changes"},
		"a second program's sources under src": {map[string]string{".reddington/modules.toml": "[[module]]\nfile = 'OTHER.EXE'\n" +
			"kind = 'game'\nsources = 'src/other/*.c'\n"}, true, "the sources of OTHER.EXE"},
		"more hashes than programs": {map[string]string{RecordFile: "id = 'x'\nprefix = 'fa'\nexe = 'ANT.EXE'\nsha256 = ['" +
			strings.Repeat("a", 64) + "', '" + strings.Repeat("b", 64) + "']\n"}, true, "2 hashes for 1 programs"},
		"files no rule places": {map[string]string{"ghidra_functions_x.txt": ""}, true, "ghidra_functions_x.txt"},
	} {
		dir := migrationProject(t)
		if c.committed {
			putFiles(t, dir, c.files)
			commit(t, dir)
		} else {
			commit(t, dir)
			putFiles(t, dir, c.files)
		}
		if _, err := Migrate(dir); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := os.Stat(filepath.Join(dir, "src", "fa_00401000.cpp")); err != nil {
			t.Errorf("%s: the sources moved: %v", name, err)
		}
	}
}
