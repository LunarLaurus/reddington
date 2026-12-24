package scaffold

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// pageScript loads the scaffolded site/main.js as a module and prints what the page would show for a report.
const pageScript = `
const page = require(process.argv[2]);
const data = JSON.parse(require('fs').readFileSync(process.argv[3], 'utf8'));
const out = {headline: page.headline(data)};
if (data.programs) {
  out.rows = page.programRows(data);
  out.segments = data.programs.rows.map(page.segmentRows);
}
process.stdout.write(JSON.stringify(out));
`

type page struct {
	Headline [][]string   `json:"headline"`
	Rows     [][]string   `json:"rows"`
	Segments [][][]string `json:"segments"`
}

// render runs progress.py on the project and the page's functions on its report.
func render(t *testing.T, dir string) page {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	report := filepath.Join(t.TempDir(), "progress.json")
	if b, err := exec.Command(python, "-I", filepath.Join(dir, "tools", "progress.py"), "--output", report,
		"--commit", "abc", "--generated", "now").CombinedOutput(); err != nil {
		t.Fatalf("progress.py: %v\n%s", err, b)
	}
	script := filepath.Join(t.TempDir(), "page.js")
	if err := os.WriteFile(script, []byte(pageScript), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command(node, script, filepath.Join(dir, "site", "main.js"), report).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, b)
	}
	var p page
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	return p
}

func TestThePageLeadsWithTheGamesOwnCodeAndNamesWhatIsNotSeparated(t *testing.T) {
	p := render(t, programsProject(t))
	if len(p.Headline) != 4 {
		t.Fatalf("headline: %q", p.Headline)
	}
	if first := p.Headline[0]; first[0] != "0.76%" || !strings.Contains(first[1], "game's own code") ||
		!strings.Contains(first[1], "ENGINE.DLL still counts whole, its libraries") {
		t.Errorf("first tile %q: 40 of at most 5,246 bytes, an upper bound naming what is not separated", first)
	}
	if b := p.Headline[2]; b[0] != "40 of at most 5,246" {
		t.Errorf("bytes tile %q", b)
	}
	if o := p.Headline[3]; !strings.Contains(o[1], "LAUNCH.EXE") || !strings.Contains(o[1], "apart from the game") {
		t.Errorf("optional tile %q", o)
	}
	rows := map[string][]string{}
	for _, r := range p.Rows {
		rows[r[0]] = r
	}
	if r := rows["ENGINE.DLL"]; r[1] != "the game's (proposed)" || !strings.HasPrefix(r[5], "N/A: ") ||
		!strings.Contains(r[5], "not separated yet") || r[6] != "notices of MFC" {
		t.Errorf("ENGINE.DLL row %q", r)
	}
	if r := rows["GAME.EXE"]; r[1] != "the game's" ||
		r[4] != "1 function, 32 bytes; the gate confirms 1 (2026-12-23 10:00 UTC)" || r[5] != "4,128 bytes (0.78% matched)" ||
		r[6] != "64 bytes of libraries" {
		t.Errorf("GAME.EXE row %q", r)
	}
	if r := rows["SIGVERIF.EXE"]; r[1] != "part of Windows (proposed)" || r[4] != "not counted" {
		t.Errorf("SIGVERIF.EXE row %q", r)
	}
	if r := rows["LAUNCH.EXE"]; r[1] != "another maker's launcher" || r[2] != "Macromedia, Inc." {
		t.Errorf("LAUNCH.EXE row %q", r)
	}
	var segs [][]string
	for i, r := range p.Rows {
		if r[0] == "GAMEW.EXE" {
			segs = p.Segments[i]
		}
	}
	if len(segs) != 2 || segs[1][0] != "segment 2" || segs[1][2] != "1 function, 8 bytes (16.00%)" ||
		segs[0][2] != "0 functions, 0 bytes (0.00% of its 68 own bytes; 32 are libraries)" {
		t.Errorf("GAMEW.EXE segments %q", segs)
	}
	if r := rows["GAMEW.EXE"]; r[5] != "118 bytes (6.78% matched), the code less the libraries a person marked" ||
		r[6] != "32 bytes of libraries" {
		t.Errorf("GAMEW.EXE row %q", r)
	}
}

func TestAProjectWithoutAModuleFileKeepsTheOneProgramsHeadline(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	p := render(t, dir)
	if len(p.Headline) != 3 || p.Headline[0][1] != "of the program's code matched, by bytes" || p.Rows != nil {
		t.Fatalf("page %+v", p)
	}
}
