package scaffold

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// movedProject is a repository whose first program was worked on for two commits under src/ and then moved into a version
// folder, where a second program joined it.
func movedProject(t *testing.T) string {
	t.Helper()
	dir := fixtureProject(t, "msvc", "Fixture Ant", "fa", 0x9000, []uint32{0x401000, 0x401040})
	hashA, hashB := strings.Repeat("a", 64), strings.Repeat("b", 64)
	commit := func(date string) {
		for _, args := range [][]string{{"add", "-A"}, {"commit", "-q", "-m", date}} {
			cmd := exec.Command("git", append([]string{"-C", dir, "-c", "user.name=t", "-c", "user.email=t@example.invalid",
				"-c", "core.hooksPath=none", "-c", "commit.gpgsign=false"}, args...)...)
			cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE="+date, "GIT_COMMITTER_DATE="+date)
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("git %v: %v\n%s", args, err, out)
			}
		}
	}
	if out, err := exec.Command("git", "-C", dir, "init", "-q").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v\n%s", err, out)
	}
	putFiles(t, dir, map[string]string{"src/fa_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=32\n"})
	commit("2026-01-01T10:00:00+00:00")
	putFiles(t, dir, map[string]string{"src/fa_00401040.cpp": "// 0x00401040 MATCH flags=/Od size=600\n"})
	commit("2026-02-01T10:00:00+00:00")

	file := func(prefix, title, hash, extra string) string {
		return "\n[[version.file]]\nprefix = '" + prefix + "'\ntitle = '" + title + "'\nexe = '" + title +
			"'\ncompiler = 'msvc-6.0-8168'\nflags = '/O2'\ncode_end = '0x402000'\nsha256 = '" + hash + "'\n" + extra
	}
	if err := os.MkdirAll(filepath.Join(dir, "targets", "4.0", "fa"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "src"), filepath.Join(dir, "targets", "4.0", "fa", "src")); err != nil {
		t.Fatal(err)
	}
	putFiles(t, dir, map[string]string{
		".reddington/scaffold.toml": "title = 'Fixture Ant'\npublisher = 'Maker'\nsha256 = ['" + hashA + "', '" + hashB + "']\n" +
			"\n[[version]]\nname = '4.0'\ntitle = 'Version 4.0'\n" + file("fa", "Ant.exe", hashA, "old_src = 'src'\n") +
			file("bb", "Second Tool", hashB, ""),
		"targets/4.0/fa/ghidra_functions.txt": "0x00401000\n0x00401040\n",
		"targets/4.0/bb/ghidra_functions.txt": "0x00401000\n",
		"targets/4.0/bb/src/bb_00401000.cpp":  "// 0x00401000 MATCH flags=/O1 size=16\n",
	})
	commit("2026-03-01T10:00:00+00:00")
	return dir
}

// Several programs lose nothing a single program's page shows: the landing and version pages add their programs up and
// show each one's map and curve, and a program that moved keeps the curve of its old folder.
func TestSeveralProgramsKeepTheGraphsOfOne(t *testing.T) {
	dir := movedProject(t)
	report := filepath.Join(t.TempDir(), "progress.json")
	if _, errs, code := toolIn(t, dir, "progress", "--output", report, "--commit", "abc", "--generated", "now"); code != 0 {
		t.Fatalf("progress: exit %d\n%s", code, errs)
	}
	top := filepath.Dir(report)
	for name, file := range map[string]string{"landing": report, "version": filepath.Join(top, "targets", "4.0", "progress.json")} {
		t.Run(name, func(t *testing.T) {
			p := drawReport(t, dir, file)
			for _, section := range []string{"states", "files", "bands", "history", "map", "flags"} {
				got := p.Sections[section]
				na := ""
				if got.NA != nil {
					na = *got.NA
				}
				if !got.Data || na != "" {
					t.Errorf("section %s: data %v, %q", section, got.Data, na)
				}
			}
			// The fixture has no function tables, so these two say why they are empty.
			for section, reason := range map[string]string{"parts": "no program has a tables/functions.csv",
				"help": "no program has a named source file"} {
				if got := p.Sections[section].NA; got == nil || !strings.Contains(*got, reason) {
					t.Errorf("section %s gives no reason %q", section, reason)
				}
			}
			var r struct {
				History [][]any `json:"history"`
				Bands   []struct {
					Matched int `json:"matched"`
					Total   int `json:"total"`
				} `json:"bands"`
				Units []struct {
					Prefix  string  `json:"prefix"`
					History [][]any `json:"history"`
					Ranges  [][]int `json:"ranges"`
				} `json:"units"`
			}
			raw, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(raw, &r); err != nil {
				t.Fatal(err)
			}
			var matched, total int
			for _, b := range r.Bands {
				matched, total = matched+b.Matched, total+b.Total
			}
			if matched != 3 || total != 3 {
				t.Errorf("bands: %d of %d, want 3 of 3", matched, total)
			}
			want := [][]any{{"2026-01-01T10:00:00+00:00", 1.0, 32.0}, {"2026-02-01T10:00:00+00:00", 2.0, 632.0},
				{"2026-03-01T10:00:00+00:00", 3.0, 648.0}}
			if got, expected := toJSON(t, r.History), toJSON(t, want); got != expected {
				t.Errorf("history %s, want %s", got, expected)
			}
			if len(r.Units) != 2 || r.Units[0].Prefix != "fa" || len(r.Units[0].History) != 2 || len(r.Units[0].Ranges) != 2 {
				t.Errorf("units: %+v", r.Units)
			}
		})
	}
	// With function tables the parts and the files to work on are added up too.
	raw, err := os.ReadFile(report)
	if err != nil {
		t.Fatal(err)
	}
	var sums map[string]any
	if err := json.Unmarshal(raw, &sums); err != nil {
		t.Fatal(err)
	}
	part := map[string]any{"key": "program", "label": "Own code", "basis": "contributor-claimed", "functions": 3, "bytes": 900,
		"matched": 2, "matched_bytes": 300, "passed": nil, "passed_bytes": nil}
	sums["parts"], sums["made"], sums["parts_missing"] = []any{part}, part, []any{"Second Tool"}
	sums["help"] = []any{map[string]any{"version": "4.0", "prefix": "fa", "label": "Ant.exe", "name": "ant.cpp", "left": 1,
		"bytes_left": 600}}
	withTables := filepath.Join(top, "with-tables.json")
	putFiles(t, top, map[string]string{"with-tables.json": toJSON(t, sums)})
	p := drawReport(t, dir, withTables)
	if got := p.Sections["parts"]; !got.Data || got.NA == nil || !strings.Contains(*got.NA, "left out: Second Tool") {
		t.Errorf("parts: %+v", got)
	}
	if got := p.Sections["help"]; !got.Data {
		t.Errorf("help: %+v", got)
	}
	// The moved program's own page keeps its curve.
	own := drawReport(t, dir, filepath.Join(top, "targets", "4.0", "fa", "progress.json"))
	if got := own.Sections["history"]; !got.Data {
		t.Errorf("the moved program has no curve")
	}
}

func toJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
