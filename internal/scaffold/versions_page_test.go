package scaffold

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTheLandingVersionAndProgramPages(t *testing.T) {
	dir := fixtureProject(t, "msvc", "Fixture Ant", "fa", 0x9000, []uint32{0x401000, 0x401040})
	hashA, hashB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	file := func(prefix, title, hash string) string {
		return "\n[[version.file]]\nprefix = '" + prefix + "'\ntitle = '" + title + "'\nexe = '" + title +
			"'\ncompiler = 'msvc-6.0-8168'\nflags = '/O2'\ncode_end = '0x402000'\nsha256 = '" + hash + "'\n"
	}
	putFiles(t, dir, map[string]string{
		".reddington/scaffold.toml": "title = 'Fixture Ant'\npublisher = 'Maker'\nsha256 = ['" + hashA + "', '" + hashB + "']\n" +
			"\n[[version]]\nname = '4.0'\ntitle = 'Version 4.0'\n" + file("aa", "Ant.exe", hashA) + file("bb", "Second Tool", hashB),
		"targets/4.0/aa/ghidra_functions.txt": "0x00401000\n",
		"targets/4.0/aa/src/aa_00401000.cpp":  "// 0x00401000 MATCH flags=/O2 size=32\n",
		"targets/4.0/bb/ghidra_functions.txt": "0x00401000\n",
		"targets/4.0/bb/src/bb_00401000.cpp":  "// 0x00401000 OPEN\n",
	})
	report := filepath.Join(t.TempDir(), "progress.json")
	if _, errs, code := toolIn(t, dir, "progress", "--output", report, "--commit", "abc", "--generated", "now"); code != 0 {
		t.Fatalf("progress: exit %d\n%s", code, errs)
	}
	landing := drawReport(t, dir, report)
	for _, want := range []string{"Version 4.0", "Ant.exe", "Second Tool"} {
		if !strings.Contains(landing.Added, want) {
			t.Errorf("the landing page has no %q: %s", want, landing.Added)
		}
	}
	if !strings.Contains(landing.Sub, "compiles to the original bytes with Visual C++ 6.0") {
		t.Errorf("subtitle: %s", landing.Sub)
	}
	if len(landing.Tiles) != 3 || !strings.Contains(landing.Tiles[0][1], "all versions") {
		t.Errorf("tiles: %v", landing.Tiles)
	}
	version := drawReport(t, dir, filepath.Join(filepath.Dir(report), "targets", "4.0", "progress.json"))
	if !strings.HasSuffix(version.Heading, ": Version 4.0") || !strings.Contains(version.Added, "All versions") {
		t.Errorf("version page: heading %q, added %q", version.Heading, version.Added)
	}
	one := drawReport(t, dir, filepath.Join(filepath.Dir(report), "targets", "4.0", "bb", "progress.json"))
	if len(one.Tiles) == 0 {
		t.Errorf("a program's page has no figures")
	}
}
