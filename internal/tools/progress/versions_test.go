package progress

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// versionsProject writes a repository of two versions: each its own c1, and one c2 that both ship. Version 4.1 also has a
// program nobody has started.
func versionsProject(t *testing.T) (root string, write func(name, text string)) {
	t.Helper()
	root = t.TempDir()
	write = func(name, text string) {
		p := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	hashes := []string{strings.Repeat("a", 64), strings.Repeat("b", 64), strings.Repeat("c", 64)}
	file := func(prefix, hash string) string {
		return "\n[[version.file]]\nprefix = '" + prefix + "'\ntitle = '" + strings.ToUpper(prefix) + ".DLL'\nexe = '" +
			strings.ToUpper(prefix) + ".DLL'\ncompiler = 'msvc-6.0-8168'\nflags = '/O2'\ncode_end = '0x402000'\nsha256 = '" + hash + "'\n"
	}
	write(".reddington/scaffold.toml", "title = 'Fix'\nsha256 = ['"+strings.Join(hashes, "', '")+"']\n"+
		"\n[[version]]\nname = '4.0'\ntitle = 'Version 4.0'\n"+file("c1", hashes[0])+file("c2", hashes[2])+
		"\n[[version]]\nname = '4.1'\ntitle = 'Version 4.1'\n"+file("c1", hashes[1])+file("c2", hashes[2])+
		"\n[[shared]]\nprefix = 'c2'\nsha256 = '"+hashes[2]+"'\nversions = ['4.0', '4.1']\n")
	for _, dir := range []string{"targets/4.0/c1", "targets/4.1/c1", "shared/c2"} {
		prefix := filepath.Base(dir)
		write(dir+"/ghidra_functions.txt", "0x00401000\n0x00401010\n")
		write(dir+"/src/"+prefix+"_00401000.cpp", "// 0x00401000 MATCH flags=/O2 size=16\n")
	}
	write("targets/4.1/modules.toml", "[[module]]\nfile = 'C1.DLL'\nkind = 'game'\ncode_bytes = 9000\n\n"+
		"[[module]]\nfile = 'NEW.DLL'\nkind = 'game'\ncode_bytes = 500\n\n[[module]]\nfile = 'OS.DLL'\nkind = 'system'\ncode_bytes = 700\n")
	return root, write
}

type totalsOf struct {
	Matched      int `json:"matched"`
	Functions    int `json:"functions"`
	MatchedBytes int `json:"matched_bytes"`
	Bytes        int `json:"bytes"`
}

func readJSON[T any](t *testing.T, name string) T {
	t.Helper()
	var v T
	data, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return v
}

func TestVersionsGetThreeLevelsOfReport(t *testing.T) {
	root, _ := versionsProject(t)
	out := filepath.Join(root, "site", "progress.json")
	if code := Run(Options{Root: root, Output: out, Commit: "c", Generated: "now"}, io.Discard, os.Stderr); code != 0 {
		t.Fatalf("exit %d", code)
	}
	type block struct {
		Name   string   `json:"name"`
		Totals totalsOf `json:"totals"`
		Files  []struct {
			Prefix string `json:"prefix"`
			Report string `json:"report"`
		} `json:"files"`
		NotStarted []struct {
			File  string `json:"file"`
			Bytes int    `json:"bytes"`
		} `json:"not_started"`
	}
	top := readJSON[struct {
		Totals   totalsOf `json:"totals"`
		Shared   bool     `json:"shared"`
		Versions []block  `json:"versions"`
	}](t, out)
	// Three distinct programs of 4,198,400 to 4,202,496: each counts its own bytes once; NEW.DLL adds bytes and no functions.
	one := top.Versions[0].Totals.Bytes / 2
	if !top.Shared || top.Totals.Matched != 3 || top.Totals.Functions != 6 || top.Totals.Bytes != 3*one+500 {
		t.Fatalf("totals: %+v, one program %d bytes", top.Totals, one)
	}
	later := top.Versions[1]
	if later.Totals.Matched != 2 || later.Totals.Functions != 4 || later.Totals.Bytes != 2*one+500 ||
		len(later.NotStarted) != 1 || later.NotStarted[0].File != "NEW.DLL" {
		t.Fatalf("version 4.1: %+v", later)
	}
	for _, v := range top.Versions {
		for _, f := range v.Files {
			page := readJSON[struct {
				Target struct {
					Version string `json:"version"`
					Prefix  string `json:"prefix"`
				} `json:"target"`
			}](t, filepath.Join(root, "site", filepath.FromSlash(f.Report)))
			if page.Target.Version != v.Name || page.Target.Prefix != f.Prefix {
				t.Errorf("%s: %+v", f.Report, page.Target)
			}
		}
		readJSON[struct{}](t, filepath.Join(root, "site", "targets", v.Name, "progress.json"))
	}
}

func TestVersionsRemoveTheReportsTheRecordDropped(t *testing.T) {
	root, write := versionsProject(t)
	write("site/targets/3.0/c1/progress.json", "{}")
	write("site/targets/3.0/progress.json", "{}")
	write("site/targets/4.0/old/progress.json", "{}")
	write("site/targets/4.0/old/progress-functions-1.json", "[]")
	write("site/targets/notes/readme.txt", "kept")
	// With --output at the top the folder of the reports is the folder of the sources.
	write("site/targets/2.0/c1/progress.json", "{}")
	write("site/targets/2.0/c1/src/a.cpp", "int a;")
	out := filepath.Join(root, "site", "progress.json")
	if code := Run(Options{Root: root, Output: out, Commit: "c", Generated: "now"}, io.Discard, os.Stderr); code != 0 {
		t.Fatalf("exit %d", code)
	}
	for name, kept := range map[string]bool{"3.0/c1": false, "3.0/progress.json": false, "4.0/old": false, "notes": true, "4.0/c1": true,
		"2.0/c1/progress.json": false, "2.0/c1/src/a.cpp": true} {
		_, err := os.Stat(filepath.Join(root, "site", "targets", filepath.FromSlash(name)))
		if (err == nil) != kept {
			t.Errorf("%s: kept is %v, want %v", name, err == nil, kept)
		}
	}
}

func TestVersionsCheckStatusAsksForATableOfEachVersion(t *testing.T) {
	root, write := versionsProject(t)
	write("STATUS.md", "Matched functions: 0, 0 bytes of at most 0\n")
	var said strings.Builder
	if code := Run(Options{Root: root, Check: true}, &said, os.Stderr); code != 1 {
		t.Fatalf("exit %d\n%s", code, said.String())
	}
	var lines []string
	for _, l := range strings.Split(said.String(), "\n") {
		if _, row, found := strings.Cut(l, "needs this line: "); found {
			lines = append(lines, row)
		}
		if _, row, found := strings.Cut(l, "Write in STATUS.md: "); found {
			row, _, _ = strings.Cut(row, " (")
			lines = append(lines, row)
		}
	}
	write("STATUS.md", strings.Join(lines, "\n")+"\n")
	said.Reset()
	if code := Run(Options{Root: root, Check: true}, &said, os.Stderr); code != 0 {
		t.Fatalf("exit %d with %q\n%s", code, lines, said.String())
	}
}
