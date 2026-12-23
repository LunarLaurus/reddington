package scaffold

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// programsProject scaffolds a project and gives it the files a game with several programs has: the module file, the
// exe's tables, and sources for the exe, a launcher and a 16-bit program.
func programsProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".reddington/modules.toml": `target = 'GAME.EXE'

[[module]]
file = 'ENGINE.DLL'
format = 'pe'
kind = 'game'
confirmed = false
maker = ''
code_bytes = 1000
notices = ['MFC']

[[module]]
file = 'GAME.EXE'
format = 'pe'
kind = 'game'
confirmed = true
maker = ''
code_bytes = 36864
notices = []
compiler = 'msvc-5.0-sp3'
tables = 'tables'
sources = 'src/gm_*.cpp'
gate = 'tables/gate.csv'

[[module]]
file = 'GAMEW.EXE'
format = 'ne'
kind = 'game'
confirmed = true
maker = ''
code_bytes = 150
notices = []
compiler = 'msc-7.0'
sources = 'src/win16/*.c'
gate = 'tables/gamew-gate.csv'
segments = [{number = 1, bytes = 100}, {number = 2, bytes = 50}]
library = [{start = '1:0000', end = '1:0020', name = 'the C run-time library', basis = 'the symbol file'}]

[[module]]
file = 'LAUNCH.EXE'
format = 'pe'
kind = 'launcher'
confirmed = true
maker = 'Macromedia, Inc.'
code_bytes = 500
notices = []
sources = 'src/la_*.cpp'

[[module]]
file = 'SIGVERIF.EXE'
format = 'pe'
kind = 'system'
confirmed = false
maker = 'Microsoft Corporation'
code_bytes = 9000
notices = []
`,
		"tables/functions.csv": "address,end,size,kind,name\n" +
			"0x00401000,0x00401020,32,program,fn_00401000\n" +
			"0x00401020,0x00401060,64,rtl,_atexit\n" +
			"0x00409000,0x0040a000,4096,program,fn_00409000\n",
		"tables/gate.csv": "# reddington-x86gate regress, 2026-12-23 10:00 UTC, 2 functions: 1 SAME\n" +
			"address,size,verdict,resolved,masked\n0x00401000,32,SAME,1,0\n0x00409000,4096,DIFFERENT,0,0\n",
		"tables/gamew-gate.csv": "# reddington-x86gate regress, 2026-12-23 11:00 UTC, 1 functions: 1 SAME\n" +
			"address,size,verdict,resolved,masked\n0x00020010,8,SAME,0,0\n",
		"src/gm_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=32\nvoid f() {}\n",
		"src/la_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=20\nvoid g() {}\n",
		"src/win16/A.c":       "// 2:0010 MATCH flags=/AM size=8\nvoid a() {}\n// 1:0000 OPEN flags=/AM\nvoid b() {}\n",
	}
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

type programRow struct {
	File          string   `json:"file"`
	Kind          string   `json:"kind"`
	Counted       bool     `json:"counted"`
	Matched       *int     `json:"matched"`
	MatchedBytes  *int     `json:"matched_bytes"`
	Open          *int     `json:"open"`
	OwnBytes      *int     `json:"own_bytes"`
	CodeBytes     int      `json:"code_bytes"`
	Notices       []string `json:"notices"`
	LibraryBytes  *int     `json:"library_bytes"`
	ThunkBytes    *int     `json:"thunk_bytes"`
	SegmentsCount int      `json:"-"`
	Segments      []struct {
		Number       int `json:"number"`
		Bytes        int `json:"bytes"`
		LibraryBytes int `json:"library_bytes"`
		Matched      int `json:"matched"`
		MatchedBytes int `json:"matched_bytes"`
	} `json:"segments"`
	OwnFrom string `json:"own_from"`
	Gate    *struct {
		Run            string `json:"run"`
		Checked        int    `json:"checked"`
		Same           int    `json:"same"`
		Confirmed      int    `json:"confirmed"`
		ConfirmedBytes int    `json:"confirmed_bytes"`
	} `json:"gate"`
}

type programTotal struct {
	Programs     []string `json:"programs"`
	Matched      int      `json:"matched"`
	MatchedBytes int      `json:"matched_bytes"`
	OwnBytes     *int     `json:"own_bytes"`
	AtMostBytes  int      `json:"at_most_bytes"`
	Complete     bool     `json:"complete"`
	Missing      []string `json:"missing"`
}

func TestTheReportCountsEachProgramAndTheGameTotal(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 is not installed")
	}
	dir := programsProject(t)
	out := filepath.Join(t.TempDir(), "progress.json")
	if b, err := exec.Command(python, "-I", filepath.Join(dir, "tools", "progress.py"), "--output", out,
		"--commit", "abc", "--generated", "now").CombinedOutput(); err != nil {
		t.Fatalf("progress.py: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var report struct {
		Programs *struct {
			Target string       `json:"target"`
			Rows   []programRow `json:"rows"`
			Game   programTotal `json:"game"`
			All    programTotal `json:"with_optional"`
		} `json:"programs"`
	}
	if err := json.Unmarshal(raw, &report); err != nil {
		t.Fatal(err)
	}
	p := report.Programs
	if p == nil || p.Target != "GAME.EXE" || len(p.Rows) != 5 {
		t.Fatalf("programs: %+v", p)
	}
	rows := map[string]programRow{}
	for _, r := range p.Rows {
		rows[r.File] = r
	}
	if g := rows["GAME.EXE"]; !g.Counted || *g.Matched != 1 || *g.MatchedBytes != 32 || *g.OwnBytes != 4128 ||
		*g.LibraryBytes != 64 {
		t.Errorf("GAME.EXE: %+v", g)
	}
	if e := rows["ENGINE.DLL"]; e.OwnBytes != nil || *e.Matched != 0 || e.CodeBytes != 1000 {
		t.Errorf("ENGINE.DLL: own code not separated must be null, matched 0: %+v", e)
	}
	w := rows["GAMEW.EXE"]
	if *w.Matched != 1 || *w.MatchedBytes != 8 || *w.Open != 1 || len(w.Segments) != 2 || w.Segments[1].Matched != 1 ||
		w.Segments[1].MatchedBytes != 8 || w.Segments[0].Bytes != 100 || w.Segments[0].LibraryBytes != 32 {
		t.Errorf("GAMEW.EXE: %+v", w)
	}
	if w.OwnBytes == nil || *w.OwnBytes != 118 || *w.LibraryBytes != 32 || w.OwnFrom != "library ranges" {
		t.Errorf("GAMEW.EXE's own code is its code less the declared library ranges: %+v", w)
	}
	if g := rows["GAME.EXE"]; g.OwnFrom != "tables" {
		t.Errorf("GAME.EXE's own code comes from its tables: %q", g.OwnFrom)
	}
	if g := rows["GAME.EXE"].Gate; g == nil || g.Checked != 2 || g.Same != 1 || g.Confirmed != 1 ||
		g.ConfirmedBytes != 32 ||
		g.Run != "reddington-x86gate regress, 2026-12-23 10:00 UTC, 2 functions: 1 SAME" {
		t.Errorf("GAME.EXE gate: %+v", g)
	}
	if g := rows["GAMEW.EXE"].Gate; g == nil || g.Confirmed != 1 || g.ConfirmedBytes != 8 {
		t.Errorf("GAMEW.EXE gate (2:0010 is 0x00020010 in the table): %+v", g)
	}
	if rows["LAUNCH.EXE"].Gate != nil {
		t.Error("a program without a gate table has a gate figure")
	}
	if s := rows["SIGVERIF.EXE"]; s.Counted || s.Matched != nil {
		t.Errorf("SIGVERIF.EXE is Windows': listed, never counted: %+v", s)
	}
	game := p.Game
	if game.Matched != 2 || game.MatchedBytes != 40 || game.Complete || len(game.Missing) != 1 ||
		game.AtMostBytes != 4128+1000+118 || game.OwnBytes != nil {
		t.Errorf("game total: %+v; only ENGINE.DLL has no separated own code", game)
	}
	if all := p.All; all.Matched != 3 || all.MatchedBytes != 60 || all.AtMostBytes != 4128+1000+118+500 {
		t.Errorf("with optional modules: %+v", all)
	}
}
