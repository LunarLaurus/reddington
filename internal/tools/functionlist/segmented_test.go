package functionlist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func project16(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	write(t, root, ".reddington/modules.toml", "target = 'GAME16.EXE'\n\n[[module]]\nfile = 'LAUNCH.EXE'\nkind = 'launcher'\n\n"+
		"[[module]]\nfile = 'GAME16.EXE'\nformat = 'ne'\ncompiler = 'msc-7.0'\nsources = 'src/game16/*.c'\n")
	write(t, root, "src/game16/Late.c", "// 10:0010 MATCH flags=/AM /G2 size=6\nvoid Late(void) {}\n")
	write(t, root, "src/game16/Second.c", "// 2:00a2 MATCH flags=/AM /G2 size=8\nvoid Second(void) {}\n")
	write(t, root, "src/game16/First.c", "// 1:552a MATCH flags=/AM /G2 size=4\nvoid First(void) {}\n")
	write(t, root, "src/game16/Open.c", "// 1:0010 OPEN flags=/AM /G2\nvoid Open(void) {}\n")
	write(t, root, "src/game16/Many.c", "// 1:96a6 MATCH flags=/AM /G2 size=2\nvoid A(void) {}\n// 1:96ac MATCH flags=/AM /G2 size=3\nvoid B(void) {}\n")
	write(t, root, "src/game16/notes.h", "// 1:0001 MATCH flags=/AM size=1\n")
	write(t, root, "src/other.c", "// 1:0002 MATCH flags=/AM size=1\n")
	return root
}

func TestTheListOfA16BitProgramIsSortedBySegmentThenOffset(t *testing.T) {
	root := project16(t)
	m, err := FindModule(root, "game16.exe")
	if err != nil || m.File != "GAME16.EXE" || m.Compiler != "msc-7.0" || m.Sources != "src/game16/*.c" {
		t.Fatalf("module = %+v, %v", m, err)
	}
	items, err := CollectSegmented(root, m)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.Address+" "+it.Name+" "+it.Symbol+" "+it.Source)
	}
	want := []string{
		"1:552a First _First src/game16/First.c",
		"1:96a6 Many_1_96a6  src/game16/Many.c",
		"1:96ac Many_1_96ac  src/game16/Many.c",
		"2:00a2 Second _Second src/game16/Second.c",
		"10:0010 Late _Late src/game16/Late.c",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("items:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestTheListOfA16BitProgramHasTheLayoutOfTheCommittedOne(t *testing.T) {
	items := []SegItem{{Name: "First", Symbol: "_First", Source: "src/game16/First.c", Address: "1:552a", Segment: 1, Offset: 0x552a, Size: 4, Flags: "/AM /G2"},
		{Name: "Many_1_96a6", Source: "src/game16/Many.c", Address: "1:96a6", Segment: 1, Offset: 0x96a6, Size: 2, Flags: "/AM"}}
	text := BuildSegmented(items, SegmentedBanner("GAME16.EXE", "msc-7.0", "orig/GAME16.SYM"))
	want := "# GAME16.EXE functions whose header says MATCH: segment:offset, size and switches only, no bytes.\n" +
		"# Checked by reddington-x86gate with --compiler msc-7.0 and --symbols orig/GAME16.SYM.\n\n" +
		"[[function]]\nname = \"First\"\nsymbol = \"_First\"\nsource = \"src/game16/First.c\"\naddress = \"1:552a\"\nsize = 4\nflags = \"/AM /G2\"\n\n" +
		"[[function]]\nname = \"Many_1_96a6\"\nsource = \"src/game16/Many.c\"\naddress = \"1:96a6\"\nsize = 2\nflags = \"/AM\"\n"
	if text != want || Count(text) != 2 {
		t.Fatalf("text:\n%s", text)
	}
}

func TestAModuleThatIsNotThereIsAnErrorAndAMatchWithoutSizeOrFlagsNamesTheFile(t *testing.T) {
	root := project16(t)
	if _, err := FindModule(root, "NOPE.EXE"); err == nil || !strings.Contains(err.Error(), "no module NOPE.EXE") {
		t.Fatalf("err = %v", err)
	}
	if _, err := FindModule(root, "LAUNCH.EXE"); err == nil || !strings.Contains(err.Error(), "names no sources") {
		t.Fatalf("err = %v", err)
	}
	if _, err := FindModule(t.TempDir(), "GAME16.EXE"); err == nil {
		t.Fatal("no module file: no error")
	}
	m := Module{File: "GAME16.EXE", Sources: "src/game16/*.c", Compiler: "msc-7.0"}
	for text, want := range map[string]string{"// 1:0001 MATCH flags=/AM\n": "Bad.c: MATCH with no size", "// 1:0001 MATCH size=2\n": "Bad.c: MATCH with no flags"} {
		bad := t.TempDir()
		write(t, bad, "src/game16/Bad.c", text)
		if _, err := CollectSegmented(bad, m); err == nil || err.Error() != want || !IsError(err) {
			t.Errorf("%q: err = %v, want %q", text, err, want)
		}
	}
	if err := os.Remove(filepath.Join(root, "src", "game16", "Late.c")); err != nil {
		t.Fatal(err)
	}
}
