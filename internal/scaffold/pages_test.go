package scaffold

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// The page of every project is drawn from one template. These tests scaffold fixture projects shaped like the four the
// maintainer keeps (one program with named source units; many programs and no units; two programs, one 16-bit; one
// program with nothing matched yet) and draw each page in a stand-in for the browser's document. Every section must be
// there, and one without data must say "N/A" and why. The fixtures hold invented names and addresses only.

// sectionNames are the sections of the page, in the order of the page. Each has section#NAME-section, p#NAME-na for the
// "N/A" line and div#NAME-data for what it shows; the summary is only section#summary.
var sectionNames = []string{"summary", "states", "programs", "parts", "help", "files", "bands", "history", "map", "flags", "documents"}

// fakeBrowser runs the scaffolded site/main.js against a minimal document built from the ids in site/index.html, so a
// call for an element the page does not have fails here, and prints what each section shows.
const fakeBrowser = `
const fs = require('fs');
const path = require('path');
const [mainJs, reportFile, indexFile, hash, typed] = process.argv.slice(2);
const ids = new Set();
const above = {}; // the ids of the elements around each element that has one, nearest first
const open = [];
const voids = new Set(['meta', 'link', 'input', 'br', 'img']);
fs.readFileSync(indexFile, 'utf8').replace(/<!--[\s\S]*?-->/g, '').replace(/<(\/?)([a-z0-9]+)([^>]*)>/g, (m, close, tag, rest) => {
  if (close) { open.pop(); return m; }
  const id = /\bid="([^"]+)"/.exec(rest);
  if (id) { ids.add(id[1]); above[id[1]] = open.filter((o) => o).reverse(); }
  if (!voids.has(tag) && !rest.endsWith('/')) { open.push(id ? id[1] : ''); }
  return m;
});
class Node {
  constructor(tag) { this.tag = tag; this.kids = []; this.own = ''; this.hidden = false; this.className = ''; this.style = {};
    this.attrs = {}; this.width = 960; this.height = 200; this.value = ''; }
  set textContent(v) { this.own = String(v); this.kids = []; }
  get textContent() { return this.own + this.kids.map((k) => k.textContent).join(''); }
  appendChild(k) { this.kids.push(k); return k; }
  setAttribute(k, v) { this.attrs[k] = v; }
  addEventListener(event, run) { (this.on = this.on || {})[event] = run; }
  showModal() { this.open = true; }
  close() { this.open = false; }
  focus() {}
  getContext() { return {clearRect() {}, fillRect() {}}; }
  get hasContent() { return this.textContent.trim() !== '' || this.kids.length > 0; }
}
const registry = {};
const byId = (id) => registry[id] || (ids.has(id) ? (registry[id] = new Node('#' + id)) : null);
// The head of the page and what the script adds beside the template's own elements.
const added = new Node('#added');
added.insertBefore = (n) => added.appendChild(n);
const head = {h1: new Node('h1'), 'header .sub': new Node('.sub')};
head.h1.parentNode = added;
// Whether anything was drawn inside the element with this id, however deep.
const drawn = (id) => Object.keys(registry).some((k) => (k === id || (above[k] || []).includes(id)) && registry[k].hasContent);
global.document = {
  getElementById: byId,
  querySelector: (sel) => {
    if (head[sel]) { return head[sel]; }
    const m = /^#([\w-]+)(?: (\w+))?$/.exec(sel);
    if (!m || !ids.has(m[1])) { throw new Error('the page has no ' + sel); }
    if (!registry[sel]) { registry[sel] = new Node(sel); above[sel] = [m[1]].concat(above[m[1]]); }
    return registry[sel];
  },
  createElement: (tag) => new Node(tag),
  createElementNS: (ns, tag) => new Node(tag),
  createTextNode: (text) => { const n = new Node('#text'); n.own = text; return n; },
};
global.window = {matchMedia: () => ({matches: false}), history: {replaceState() {}}, location: {hash: hash || '', pathname: '/'}};
// The files of function rows are read from beside the report; each address asked for is kept.
const fetched = [];
global.fetch = (url) => {
  fetched.push(url);
  const file = path.join(path.dirname(reportFile), url.split('?')[0]);
  if (!fs.existsSync(file)) { return Promise.resolve({ok: false, status: 404}); }
  return Promise.resolve({ok: true, json: () => Promise.resolve(JSON.parse(fs.readFileSync(file, 'utf8')))});
};
const page = require(mainJs);
const data = JSON.parse(fs.readFileSync(reportFile, 'utf8'));
if (data.versions || data.version) { byId('summary').parentNode = added; }
if (data.target) { page.aboutTarget(data, 'bb', 'targets/bb/'); }
page.render(data);
const out = {sections: {}, tiles: page.headline(data), rows: data.programs ? page.programRows(data) : null,
  segments: data.programs ? data.programs.rows.map(page.segmentRows) : null, names: page.SECTIONS};
for (const name of page.SECTIONS) {
  if (name === 'summary') { out.sections[name] = {na: null, data: byId('summary').hasContent}; continue; }
  const na = byId(name + '-na');
  const body = byId(name + '-data');
  if (!na || !body || !ids.has(name + '-section')) { throw new Error('the page lacks the elements of section ' + name); }
  out.sections[name] = {na: na.hidden ? null : na.textContent, data: !body.hidden && drawn(name + '-data')};
}
const settle = async () => { for (let i = 0; i < 100; i += 1) { await new Promise((r) => setImmediate(r)); } };
const text = (id) => (registry[id] ? registry[id].textContent : '');
(async () => {
  await settle();
  if (typed) {
    registry.find.value = typed;
    registry.find.on.input();
    await settle();
  }
  const list = registry['#file-functions tbody'];
  Object.assign(out, {heading: head.h1.textContent, sub: head['header .sub'].textContent, added: added.textContent,
    fetched: fetched, found: text('found'), file_note: text('file-note'), file_rows: list ? list.kids.length : 0});
  process.stdout.write(JSON.stringify(out));
})();
`

type pageResult struct {
	Sections map[string]struct {
		NA   *string `json:"na"`
		Data bool    `json:"data"`
	} `json:"sections"`
	Tiles    [][]string   `json:"tiles"`
	Rows     [][]string   `json:"rows"`
	Segments [][][]string `json:"segments"`
	Names    []string     `json:"names"`
	Fetched  []string     `json:"fetched"`
	Found    string       `json:"found"`
	FileNote string       `json:"file_note"`
	FileRows int          `json:"file_rows"`
	Heading  string       `json:"heading"`
	Sub      string       `json:"sub"`
	Added    string       `json:"added"`
	report   map[string]any
}

// fixtureProject scaffolds a project whose code section is codeSize bytes from 0x401000, with these function starts.
func fixtureProject(t *testing.T, profile, title, prefix string, codeSize uint32, starts []uint32) string {
	t.Helper()
	o := options(t, profile)
	target, err := ReadTarget(writePE(t, t.TempDir(), codeSize), "ab12")
	if err != nil {
		t.Fatal(err)
	}
	o.Title, o.Prefix, o.Target, o.Ghidra = title, prefix, target, starts
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, o); err != nil {
		t.Fatal(err)
	}
	return dir
}

func putFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// drawPage counts the project, then draws the report with the project's site/main.js.
func drawPage(t *testing.T, dir string) pageResult {
	t.Helper()
	reportFile := filepath.Join(t.TempDir(), "progress.json")
	if _, errs, code := toolIn(t, dir, "progress", "--output", reportFile, "--commit", "abc", "--generated", "now"); code != 0 {
		t.Fatalf("progress: exit %d\n%s", code, errs)
	}
	return drawReport(t, dir, reportFile)
}

// drawReport draws a report with the project's site/main.js; args are the address's fragment and a text to search for.
func drawReport(t *testing.T, dir, reportFile string, args ...string) pageResult {
	t.Helper()
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node is not installed")
	}
	script := filepath.Join(t.TempDir(), "browser.js")
	if err := os.WriteFile(script, []byte(fakeBrowser), 0o644); err != nil {
		t.Fatal(err)
	}
	b, err := exec.Command(node, append([]string{script, filepath.Join(dir, "site", "main.js"), reportFile,
		filepath.Join(dir, "site", "index.html")}, args...)...).CombinedOutput()
	if err != nil {
		t.Fatalf("node: %v\n%s", err, b)
	}
	var p pageResult
	if err := json.Unmarshal(b, &p); err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	raw, err := os.ReadFile(reportFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &p.report); err != nil {
		t.Fatal(err)
	}
	return p
}

// workshopProject has one program, 340 named source units, MFC, run-time library and import thunks, an inline function
// the gate proved, and the values a project records for what the template cannot know.
func workshopProject(t *testing.T) string {
	t.Helper()
	var starts []uint32
	functions := strings.Builder{}
	functions.WriteString("address,end,size,kind,name,module,class\n")
	units := strings.Builder{}
	units.WriteString("file,code,kind,start_from\n")
	files := map[string]string{}
	add := func(addr uint32, size int, kind, name, module string) {
		starts = append(starts, addr)
		fmt.Fprintf(&functions, "0x%08x,0x%08x,%d,%s,%s,%s,\n", addr, addr+uint32(size), size, kind, name, module)
	}
	for i := 0; i < 340; i++ {
		addr := uint32(0x401000 + i*0x40)
		unit := fmt.Sprintf("unit%03d.cpp", i)
		add(addr, 64, "program", fmt.Sprintf("fn_%08x", addr), unit)
		fmt.Fprintf(&units, "%s,0x%08x,program,sure\n", unit, addr)
		if i < 10 {
			files[fmt.Sprintf("src/fw_%08x.cpp", addr)] = fmt.Sprintf("// 0x%08x MATCH flags=-3 size=64\nvoid f%d() {}\n", addr, i)
		}
	}
	for i := 0; i < 5; i++ {
		add(uint32(0x417000+i*0x20), 32, "mfc", fmt.Sprintf("CWnd::Method%d", i), "")
	}
	for i := 0; i < 4; i++ {
		add(uint32(0x418000+i*0x20), 32, "rtl", fmt.Sprintf("_rtl%d", i), "")
	}
	for i := 0; i < 3; i++ {
		add(uint32(0x419000+i*8), 6, "import", fmt.Sprintf("imp%d", i), "")
	}
	files["tables/functions.csv"] = functions.String()
	files["tables/modules.csv"] = units.String()
	files["tables/inline.csv"] = "address,size,masked\n0x00401500,64,0\n"
	files["tables/queue.csv"] = "address\n0x00401280\n0x004012c0\n"
	files["docs/NOTES.md"] = "# Notes of the fixture\n"
	files[".reddington/modules.toml"] = `target = 'GAME.EXE'

[[module]]
file = 'GAME.EXE'
format = 'pe'
kind = 'game'
confirmed = true
maker = 'Fixture Maker'
code_bytes = 102400
notices = ['MFC']
compiler = 'borland'
tables = 'tables'
sources = 'src/fw_*.cpp'
`
	dir := fixtureProject(t, "borland", "Fixture Workshop", "fw", 0x19000, starts)
	putFiles(t, dir, files)
	record := read(t, dir, RecordFile) + "runtime_label = 'Fixture run-time library'\n" +
		"extra_checks = ['python3 -I tools/check.py --lint', 'python3 -I tools/next.py --check']\n\n[basis]\nmain = 'reproduced'\n"
	putFiles(t, dir, map[string]string{RecordFile: record})
	if _, err := Refresh(dir, false); err != nil {
		t.Fatal(err)
	}
	return dir
}

// strikeProject has 25 programs and no table of source units: the functions fall into groups by part.
func strikeProject(t *testing.T) string {
	t.Helper()
	var toml strings.Builder
	toml.WriteString("target = 'GAME.EXE'\n\n[[module]]\nfile = 'GAME.EXE'\nformat = 'pe'\nkind = 'game'\nconfirmed = true\n" +
		"maker = ''\ncode_bytes = 4000\nnotices = []\ntables = 'tables'\nsources = 'src/fs_*.cpp'\n")
	for i := 1; i < 25; i++ {
		kind, maker := "third-party", "Fixture Chips"
		if i%3 == 0 {
			kind, maker = "unknown", ""
		}
		fmt.Fprintf(&toml, "\n[[module]]\nfile = 'LIB%02d.DLL'\nformat = 'pe'\nkind = '%s'\nconfirmed = false\nmaker = '%s'\n"+
			"code_bytes = %d\nnotices = []\n", i, kind, maker, 1000*i)
	}
	dir := fixtureProject(t, "msvc", "Fixture Strike", "fs", 0x9000, []uint32{0x401000, 0x401040, 0x401080, 0x409000, 0x409100})
	putFiles(t, dir, map[string]string{
		".reddington/modules.toml": toml.String(),
		"tables/functions.csv": "address,end,size,kind,name\n0x00401000,0x00401040,64,program,fn_00401000\n" +
			"0x00401040,0x00401080,64,program,fn_00401040\n0x00401080,0x00401100,128,program,fn_00401080\n" +
			"0x00409000,0x00409100,256,rtl,_rtl\n0x00409100,0x00409106,6,import,imp\n",
		"src/fs_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=64\nvoid f() {}\n",
	})
	if err := os.RemoveAll(filepath.Join(dir, "docs")); err != nil {
		t.Fatal(err)
	}
	return dir
}

// antProject has two programs, one of them a 16-bit program with segments and library ranges, and no source units.
func antProject(t *testing.T) string {
	t.Helper()
	dir := fixtureProject(t, "msvc", "Fixture Ant", "fa", 0x9000, []uint32{0x401000, 0x401040})
	putFiles(t, dir, map[string]string{
		".reddington/modules.toml": `target = 'ANT.EXE'

[[module]]
file = 'ANT.EXE'
format = 'pe'
kind = 'game'
confirmed = true
maker = ''
code_bytes = 128
notices = []
tables = 'tables'
sources = 'src/fa_*.cpp'

[[module]]
file = 'ANT16.EXE'
format = 'ne'
kind = 'game'
confirmed = true
maker = ''
code_bytes = 150
notices = []
compiler = 'msc-7.0'
sources = 'src/win16/*.c'
segments = [{number = 1, bytes = 100}, {number = 2, bytes = 50}]
library = [{start = '1:0000', end = '1:0020', name = 'the C run-time library', basis = 'the symbol file'}]
`,
		"tables/functions.csv": "address,end,size,kind,name\n0x00401000,0x00401040,64,program,fn_00401000\n" +
			"0x00401040,0x00401080,64,program,fn_00401040\n",
		"src/fa_00401000.cpp":   "// 0x00401000 MATCH flags=/O2 size=64\nvoid f() {}\n",
		"src/win16/A.c":         "// 2:0010 MATCH flags=/AM size=8\nvoid a() {}\n// 1:0000 OPEN flags=/AM\nvoid b() {}\n",
		"tables/queue.csv":      "address\n",
		"tables/check_fail.csv": "address,file\n",
	})
	return dir
}

// loveProject has one program and nothing matched yet.
func loveProject(t *testing.T) string {
	t.Helper()
	dir := fixtureProject(t, "msvc", "Fixture Love", "fl", 0x9000, []uint32{0x401000, 0x401040})
	putFiles(t, dir, map[string]string{
		".reddington/modules.toml": `target = 'LOVE.EXE'

[[module]]
file = 'LOVE.EXE'
format = 'pe'
kind = 'game'
confirmed = true
maker = 'Fixture Soft'
code_bytes = 128
notices = []
tables = 'tables'
sources = 'src/fl_*.cpp'
`,
		"tables/functions.csv": "address,end,size,kind,name\n0x00401000,0x00401040,64,program,fn_00401000\n" +
			"0x00401040,0x00401080,64,program,fn_00401040\n",
	})
	return dir
}

// bareProject is a project as the scaffold leaves it: no module file and no tables.
func bareProject(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	return dir
}

func (p pageResult) section(t *testing.T, name string) (na string, data bool) {
	t.Helper()
	s, ok := p.Sections[name]
	if !ok {
		t.Fatalf("section %s is missing; the page has %v", name, p.Names)
	}
	if s.NA != nil {
		na = *s.NA
	}
	return na, s.Data
}

// wantSection checks one section: shown with data when reason is empty, else with an "N/A: " line holding reason.
func wantSection(t *testing.T, p pageResult, name, reason string, data bool) {
	t.Helper()
	na, got := p.section(t, name)
	switch {
	case reason == "" && na != "":
		t.Errorf("section %s has data and says %q", name, na)
	case reason != "" && (!strings.HasPrefix(na, "N/A: ") || !strings.Contains(na, reason)):
		t.Errorf("section %s says %q; want an N/A line holding %q", name, na, reason)
	}
	if got != data {
		t.Errorf("section %s: data shown is %v, want %v", name, got, data)
	}
}

func TestEveryProjectsPageHasEverySectionAndSaysWhyOneIsEmpty(t *testing.T) {
	cases := []struct {
		name    string
		project func(*testing.T) string
		want    map[string][2]string // section: reason ("" for data only), "data" or "" when only the N/A line shows
	}{
		{"workshop: one program, 340 named units", workshopProject, map[string][2]string{
			"summary": {"", "data"}, "programs": {"", "data"}, "parts": {"", "data"}, "help": {"", "data"},
			"files": {"", "data"}, "bands": {"", "data"}, "history": {"fewer than two commits", ""},
			"map": {"", "data"}, "flags": {"", "data"}, "documents": {"", "data"}}},
		{"strike: 25 programs, no units, no docs", strikeProject, map[string][2]string{
			"summary": {"", "data"}, "programs": {"", "data"}, "parts": {"", "data"},
			"help": {"no source-unit table yet", ""}, "files": {"no source-unit table yet", "data"},
			"bands": {"", "data"}, "history": {"fewer than two commits", ""}, "map": {"", "data"}, "flags": {"", "data"},
			"documents": {"no .md file in docs/", ""}}},
		{"ant: two programs, one 16-bit", antProject, map[string][2]string{
			"summary": {"", "data"}, "programs": {"", "data"}, "parts": {"", "data"},
			"help": {"no source-unit table yet", ""}, "files": {"no source-unit table yet", "data"},
			"bands": {"", "data"}, "history": {"fewer than two commits", ""}, "map": {"", "data"}, "flags": {"", "data"},
			"documents": {"", "data"}}},
		{"love: one program, nothing matched", loveProject, map[string][2]string{
			"summary": {"", "data"}, "programs": {"", "data"}, "parts": {"", "data"},
			"help": {"no source-unit table yet", ""}, "files": {"no source-unit table yet", "data"},
			"bands": {"", "data"}, "history": {"fewer than two commits", ""},
			"map": {"no function is matched yet", ""}, "flags": {"no function is matched yet", ""},
			"documents": {"", "data"}}},
		{"bare: as the scaffold leaves it", bareProject, map[string][2]string{
			"summary": {"", "data"}, "programs": {"no .reddington/modules.toml", ""},
			"parts": {"no tables/functions.csv", ""}, "help": {"no source-unit table yet", ""},
			"files": {"no tables/functions.csv", ""}, "bands": {"", "data"}, "history": {"fewer than two commits", ""},
			"map": {"no function is matched yet", ""}, "flags": {"no function is matched yet", ""},
			"documents": {"", "data"}}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := drawPage(t, c.project(t))
			if strings.Join(p.Names, " ") != strings.Join(sectionNames, " ") {
				t.Fatalf("sections %v, want %v", p.Names, sectionNames)
			}
			c.want["states"] = [2]string{"", "data"} // every report counts them
			for _, name := range sectionNames {
				wantSection(t, p, name, c.want[name][0], c.want[name][1] == "data")
			}
			for _, tile := range p.Tiles {
				if strings.TrimSpace(tile[0]) == "" || strings.TrimSpace(tile[1]) == "" {
					t.Errorf("an empty figure on the page: %q", tile)
				}
			}
		})
	}
}

func TestNoCellOfTheProgramsTableIsLeftEmpty(t *testing.T) {
	for name, project := range map[string]func(*testing.T) string{"strike": strikeProject, "ant": antProject,
		"love": loveProject, "workshop": workshopProject} {
		t.Run(name, func(t *testing.T) {
			p := drawPage(t, project(t))
			if len(p.Rows) == 0 {
				t.Fatal("no row in the programs table")
			}
			for _, r := range p.Rows {
				if len(r) != 7 {
					t.Fatalf("row %q has %d cells, want 7", r, len(r))
				}
				for i, cell := range r {
					if strings.TrimSpace(cell) == "" {
						t.Errorf("%s: cell %d is empty", r[0], i)
					}
				}
			}
			for _, rows := range p.Segments {
				for _, r := range rows {
					for _, cell := range r {
						if strings.TrimSpace(cell) == "" {
							t.Errorf("segment row %q has an empty cell", r)
						}
					}
				}
			}
		})
	}
}

func TestAMissingFigureOfTheProgramsTableSaysNAAndWhy(t *testing.T) {
	p := drawPage(t, strikeProject(t))
	if len(p.Rows) != 25 {
		t.Fatalf("%d programs, want 25", len(p.Rows))
	}
	rows := map[string][]string{}
	for _, r := range p.Rows {
		rows[r[0]] = r
	}
	// LIB03.DLL has no maker and a kind nobody knows: not counted, no separated own code.
	r := rows["LIB03.DLL"]
	if !strings.HasPrefix(r[2], "N/A: ") || !strings.Contains(r[2], "no maker") {
		t.Errorf("a program with no maker: %q", r[2])
	}
	if r[4] != "not counted" || !strings.HasPrefix(r[5], "N/A: ") || !strings.HasPrefix(r[6], "N/A: ") {
		t.Errorf("a program that is not counted: %q", r)
	}
	// LIB01.DLL is counted (third-party) but names no sources and has no tables.
	r = rows["LIB01.DLL"]
	if r[2] != "Fixture Chips" || !strings.HasPrefix(r[5], "N/A: ") || !strings.Contains(r[5], "not separated") {
		t.Errorf("a counted program whose libraries are not separated: %q", r)
	}
	if g := rows["GAME.EXE"]; !strings.HasPrefix(g[2], "N/A: ") || !strings.HasPrefix(g[5], "256 bytes") {
		t.Errorf("GAME.EXE row: %q", g)
	}
}

func TestTheReportCarriesASchemaAndTheRecordedValuesOfThePage(t *testing.T) {
	p := drawPage(t, workshopProject(t))
	if p.report["schema"] != float64(1) {
		t.Errorf("schema: %v, want 1", p.report["schema"])
	}
	site, ok := p.report["site"].(map[string]any)
	if !ok {
		t.Fatalf("site: %v", p.report["site"])
	}
	for key, want := range map[string]string{"title": "Fixture Workshop", "publisher": "Maker", "owner": "someone",
		"id": "game-decomp", "exe": "GAME.EXE", "compiler": "borland", "prefix": "fw",
		"runtime_label": "Fixture run-time library"} {
		if site[key] != want {
			t.Errorf("site.%s = %v, want %q", key, site[key], want)
		}
	}
	for _, key := range []string{"generated", "commit", "overall", "bands", "flags", "ranges", "regions", "parts", "made",
		"modules", "help", "history", "documents", "programs"} {
		if _, ok := p.report[key]; !ok {
			t.Errorf("the key %q of the report is gone", key)
		}
	}
	bare := drawPage(t, bareProject(t))
	if s, ok := bare.report["site"].(map[string]any); !ok || s["title"] != "Game" || s["runtime_label"] != "The compiler's run-time library" {
		t.Errorf("a project that records no label gets the generic one: %v", bare.report["site"])
	}
}

func TestWhatTheWorkshopDoesBeyondTheTemplateIsRecordedValues(t *testing.T) {
	dir := workshopProject(t)
	p := drawPage(t, dir)
	parts := p.report["parts"].([]any)
	labels := map[string]map[string]any{}
	for _, part := range parts {
		m := part.(map[string]any)
		labels[m["key"].(string)] = m
	}
	if labels["runtime"]["label"] != "Fixture run-time library" {
		t.Errorf("the run-time label is %v; the project records its own", labels["runtime"]["label"])
	}
	if labels["program"]["matched"] != float64(11) {
		t.Errorf("program part matched %v; 10 headers and the 1 inline function the gate proved make 11",
			labels["program"]["matched"])
	}
	overall := p.report["overall"].(map[string]any)
	if overall["basis"] != "reproduced" {
		t.Errorf("the main line's basis is %v; the project records \"reproduced\"", overall["basis"])
	}
	if !strings.Contains(read(t, dir, ".github/workflows/check.yml"), "      - run: 'python3 -I tools/check.py --lint'\n") ||
		!strings.Contains(read(t, dir, ".github/workflows/check.yml"), "      - run: 'python3 -I tools/next.py --check'\n") {
		t.Errorf("check.yml lacks the project's extra checks:\n%s", read(t, dir, ".github/workflows/check.yml"))
	}
	changed, err := Refresh(dir, true)
	if err != nil || len(changed) != 0 {
		t.Errorf("a refreshed project is current: %v, %v", changed, err)
	}
	// The scaffolded STATUS.md has no such table, so the check exits 1 and prints the line it wants there. The exit
	// status says nothing about what is checked here, the text of that line, so it is ignored.
	stdout, errs, _ := toolIn(t, dir, "progress", "--status", filepath.Join(dir, "STATUS.md"))
	out := stdout + errs
	if !strings.Contains(out, "or inline and proved by the gate") {
		t.Errorf("with inline.csv the status table says what the inline count is:\n%s", out)
	}
}

func TestAProjectWithoutInlineProofsKeepsTheStatusTableAsItWas(t *testing.T) {
	dir := loveProject(t)
	stdout, errs, _ := toolIn(t, dir, "progress", "--status", filepath.Join(dir, "STATUS.md"))
	out := stdout + errs
	if strings.Contains(out, "inline and proved") ||
		!strings.Contains(out, "| part | functions | bytes | MATCH in a header line | of these `check.py` passes | figures |") {
		t.Errorf("a project without tables/inline.csv has the plain header:\n%s", out)
	}
}

func TestTheOwnedSectionsOfThePageAreNeverHiddenInTheTemplate(t *testing.T) {
	html := read(t, bareProject(t), "site/index.html")
	for _, name := range sectionNames[1:] {
		for _, id := range []string{name + "-section", name + "-na", name + "-data"} {
			if !strings.Contains(html, `id="`+id+`"`) {
				t.Errorf("site/index.html has no element %s", id)
			}
		}
	}
	for _, line := range strings.Split(html, "\n") {
		if strings.Contains(line, "<section") && strings.Contains(line, "hidden") {
			t.Errorf("a section starts hidden, so it could be left out: %s", strings.TrimSpace(line))
		}
	}
	for _, line := range strings.Split(html, "\n") {
		if strings.Contains(line, "cAndGate") {
			t.Errorf("the template holds a name of one project: %s", strings.TrimSpace(line))
		}
	}
}

func TestNothingOfOneProjectIsWrittenIntoTheTemplate(t *testing.T) {
	for _, name := range []string{"site/main.js", "site/index.html",
		".github/workflows/check.yml"} {
		body, err := templates.ReadFile("templates/common/" + name)
		if err != nil {
			t.Fatal(err)
		}
		for _, word := range []string{"Borland", "Widget", "Maxis", "ww_", "SWAT", "SimAnt", "True Love"} {
			if strings.Contains(string(body), word) {
				t.Errorf("%s names %q, which belongs to one project's recorded values", name, word)
			}
		}
	}
}
