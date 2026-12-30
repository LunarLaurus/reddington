package layout

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var (
	hashA = strings.Repeat("a", 64)
	hashB = strings.Repeat("b", 64)
	hashC = strings.Repeat("c", 64)
)

func file(prefix, hash string) File {
	return File{Prefix: prefix, Title: prefix, Exe: prefix + ".DLL", Compiler: "msvc-6.0-8168", Flags: "/O2", CodeEnd: "0x41A000",
		SHA256: hash}
}

// twoVersions ship their own c1 and one c2 between them.
func twoVersions() Record {
	return Record{SHA256: []string{hashA, hashB, hashC},
		Versions: []Version{
			{Name: "4.0", Title: "Version 4.0", Files: []File{file("c1", hashA), file("c2", hashC)}},
			{Name: "4.1", Title: "Version 4.1", Files: []File{file("c1", hashB), file("c2", hashC)}},
		},
		Shared: []Shared{{Prefix: "c2", SHA256: hashC, Versions: []string{"4.0", "4.1"}}},
	}
}

func TestUnitsListASharedFileOnce(t *testing.T) {
	r := twoVersions()
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, u := range r.Units() {
		got = append(got, u.Name()+" "+u.Dir+" "+u.List("functions.toml")+" "+u.Modules()+" "+strings.Join(u.Versions, ","))
	}
	want := []string{
		"4.0/c1 targets/4.0/c1 targets/4.0/c1/functions.toml targets/4.0/modules.toml 4.0",
		"shared/c2 shared/c2 shared/c2/functions.toml targets/4.0/modules.toml 4.0,4.1",
		"4.1/c1 targets/4.1/c1 targets/4.1/c1/functions.toml targets/4.1/modules.toml 4.1",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("units:\n%s", strings.Join(got, "\n"))
	}
}

func TestARecordWithoutVersionsKeepsItsFilesAtTheRoot(t *testing.T) {
	units := Record{Prefix: "tl", Exe: "TL.EXE"}.Units()
	if len(units) != 1 || units[0].Src() != "src" || units[0].Tables() != "tables" ||
		units[0].List("open.toml") != ".reddington/open.toml" || units[0].Modules() != ".reddington/modules.toml" {
		t.Fatalf("units: %+v", units)
	}
}

func TestValidateRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Record)
		want   string
	}{
		"a name that starts with a dot":    {func(r *Record) { r.Versions[0].Name = ".4" }, "not starting with a dot"},
		"a prefix twice in one version":    {func(r *Record) { r.Versions[0].Files[1].Prefix = "C1" }, "listed twice"},
		"a hash the flat list lacks":       {func(r *Record) { r.SHA256 = []string{hashA, hashC} }, "public-check"},
		"a shared hash of another file":    {func(r *Record) { r.Shared[0].SHA256 = hashA }, "is not that of"},
		"the same bytes without an entry":  {func(r *Record) { r.Shared = nil }, "are the same file"},
		"a second entry with one hash":     {func(r *Record) { r.Shared = append(r.Shared, r.Shared[0]) }, "listed twice with one sha256"},
		"flags that differ between them":   {func(r *Record) { r.Versions[1].Files[1].Flags = "/O1" }, "the same exe, compiler"},
		"a program named at the top too":   {func(r *Record) { r.Exe = "C1.DLL" }, "in [[version.file]] only"},
		"another shared include folder":    {func(r *Record) { r.SharedInclude = "inc" }, `the folder "include"`},
		"a shared file in one version":     {func(r *Record) { r.Shared[0].Versions = []string{"4.0"} }, "two or more versions"},
		"a shared file a version does not": {func(r *Record) { r.Shared[0].Versions = []string{"4.0", "5.0"} }, "has no file of that prefix"},
	} {
		r := twoVersions()
		c.change(&r)
		if err := r.Validate(); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestFindTakesTheProgramOfTheFolderItRunsIn(t *testing.T) {
	root := t.TempDir()
	record := `sha256 = ["` + hashA + `", "` + hashB + `"]

[[version]]
name = "4.0"
title = "Version 4.0"

[[version.file]]
prefix = "c1"
title = "C1"
exe = "C1.DLL"
compiler = "msc-7.0"
sha256 = "` + hashA + `"

[[version.file]]
prefix = "c2"
title = "C2"
exe = "C2.DLL"
compiler = "msc-7.0"
sha256 = "` + hashB + `"
`
	below := filepath.Join(root, "targets", "4.0", "c2", "src")
	if err := os.MkdirAll(below, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(root, ".reddington"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, filepath.FromSlash(RecordFile)), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	place, err := Find(below)
	if err != nil {
		t.Fatal(err)
	}
	u, err := place.Select()
	if err != nil || u.Name() != "4.0/c2" || place.Below != "targets/4.0/c2/src" || filepath.Clean(place.Up) != filepath.Clean(root) {
		t.Fatalf("unit %q, below %q, up %q, %v", u.Name(), place.Below, place.Up, err)
	}
	top, err := Find(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := top.Select(); err == nil || !strings.Contains(err.Error(), "targets/4.0/c1") {
		t.Fatalf("the top chose a program: %v", err)
	}
}
