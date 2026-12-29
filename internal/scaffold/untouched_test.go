package scaffold

import (
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestAnEditedCounterKeepsTheWorkflowThatRunsIt(t *testing.T) {
	res := Untouched{Changed: []string{".github/workflows/pages.yml", ".github/workflows/check.yml"},
		Kept: []string{"tools/progress.py"}}
	res.holdCallers()
	slices.Sort(res.Held)
	if !slices.Equal(res.Held, []string{".github/workflows/check.yml", ".github/workflows/pages.yml"}) ||
		len(res.Changed) != 0 || res.HeldFor != "tools/progress.py" {
		t.Errorf("%+v", res)
	}
	site := Untouched{Changed: []string{".github/workflows/pages.yml"}, Kept: []string{"site/main.js"}}
	if site.holdCallers(); len(site.Held) != 0 {
		t.Errorf("an edited page does not hold the workflow back: %+v", site)
	}
}

// Each workflow downloads one named release and checks it against a hash written beside the name.
func TestTheWorkflowsPinOneRelease(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "out")
	if _, err := Write(dir, options(t, "msvc-5.0-sp3")); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".github/workflows/check.yml", ".github/workflows/pages.yml"} {
		body := read(t, dir, name)
		for _, want := range []string{`(?m)^ +VERSION: v[0-9]+[.][0-9]+[.][0-9]+$`, `(?m)^ +SHA256: [0-9a-f]{64}$`,
			`sha256sum -c -`} {
			if !regexp.MustCompile(want).MatchString(body) {
				t.Errorf("%s lacks %s", name, want)
			}
		}
	}
}

func TestRefreshUntouchedRewritesOnlyWhatReddingtonWrote(t *testing.T) {
	const (
		stale   = ".claude/skills/reddington/SKILL.md" // as written by an older version
		edited  = ".githooks/commit-msg"
		crlf    = ".github/workflows/check.yml"
		removed = ".github/workflows/pages.yml"
		added   = ".githooks/pre-push"     // new in this version of the template
		foreign = "tools/publish_pages.py" // present, never recorded
	)
	dir := t.TempDir()
	record := "id = \"x\"\ntitle = \"X\"\npublisher = \"P\"\nbuild = \"1\"\nrights = \"P\"\nowner = \"o\"\nprefix = \"x\"\n" +
		"flags = \"-O2\"\ncompiler = \"msvc-7.1\"\nexe = \"X.EXE\"\ncode_end = \"0x401000\"\nsha256 = [\"00\"]\n"
	write := func(name, body string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	read := func(name string) string {
		body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	write(RecordFile, record)
	_, want, err := ownedContent(dir)
	if err != nil {
		t.Fatal(err)
	}
	write(stale, "old text\n")
	write(edited, "my own style\n")
	write(crlf, "a\r\nb\r\n")
	write(foreign, "a tool of mine\n")
	write(WrittenFile, string(marshalWritten(map[string]string{
		stale: contentHash([]byte("old text\n")), edited: contentHash([]byte("old style\n")),
		crlf: contentHash([]byte("a\nb\n")), removed: contentHash([]byte("page\n")),
	})))

	checked, err := RefreshUntouched(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(checked.Changed, stale) || read(stale) != "old text\n" {
		t.Fatalf("check must name the stale file and write nothing: %+v", checked)
	}
	res, err := RefreshUntouched(dir, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{stale, crlf, added} {
		if !slices.Contains(res.Changed, name) || read(name) != string(want[name]) {
			t.Errorf("%s was not written: %+v", name, res)
		}
	}
	for _, name := range []string{edited, removed, foreign} {
		if !slices.Contains(res.Kept, name) || slices.Contains(res.Changed, name) {
			t.Errorf("%s must be kept: %+v", name, res)
		}
	}
	if read(edited) != "my own style\n" || read(foreign) != "a tool of mine\n" {
		t.Error("a person's file was overwritten")
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(removed))); err == nil {
		t.Error("a removed file came back")
	}
	again, err := RefreshUntouched(dir, false)
	if err != nil || len(again.Changed) != 0 {
		t.Errorf("a second refresh changed %v, err %v", again.Changed, err)
	}
}

func TestAProjectWithoutRecordedHashesKeepsEveryDifferingFile(t *testing.T) {
	dir := t.TempDir()
	record := "id = \"x\"\ntitle = \"X\"\npublisher = \"P\"\nbuild = \"1\"\nrights = \"P\"\nowner = \"o\"\nprefix = \"x\"\n" +
		"flags = \"-O2\"\ncompiler = \"msvc-7.1\"\nexe = \"X.EXE\"\ncode_end = \"0x401000\"\nsha256 = [\"00\"]\n"
	p := filepath.Join(dir, filepath.FromSlash(RecordFile))
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := RefreshUntouched(dir, false)
	if err != nil || len(res.Changed) != 0 || len(res.Kept) != len(Owned) {
		t.Errorf("res %+v err %v", res, err)
	}
	// What was missing is recorded as removed: a later run does not take it for new in the template.
	again, err := RefreshUntouched(dir, false)
	if err != nil || len(again.Changed) != 0 || again.NoRecord {
		t.Errorf("second run %+v err %v", again, err)
	}
}

// TestAProjectFromBeforeTheRecordIsReadAgainstTheEarlierTemplates writes each file as the oldest and newest earlier
// templates would have: those are refreshed, an edited one is kept, and no step of a person's is needed.
func TestAProjectFromBeforeTheRecordIsReadAgainstTheEarlierTemplates(t *testing.T) {
	const (
		skill  = ".claude/skills/reddington/SKILL.md"
		page   = ".github/workflows/check.yml"
		edited = ".githooks/commit-msg"
	)
	dir := t.TempDir()
	record := "id = \"x\"\ntitle = \"X\"\npublisher = \"P\"\nbuild = \"1\"\nrights = \"P\"\nowner = \"o\"\nprefix = \"x\"\n" +
		"flags = \"-O2\"\ncompiler = \"msvc-7.1\"\nexe = \"X.EXE\"\ncode_end = \"0x401000\"\nsha256 = [\"00\"]\n"
	put := func(name, body string) {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put(RecordFile, record)
	options, err := recordedOptions(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{skill, page} {
		entries, err := fs.ReadDir(history, historyDir(name))
		if err != nil || len(entries) == 0 {
			t.Fatalf("%s: no earlier template: %v", name, err)
		}
		body, err := history.ReadFile(path.Join(historyDir(name), entries[0].Name()))
		if err != nil {
			t.Fatal(err)
		}
		out, err := fill(map[string][]byte{name: body}, values(options, 0))
		if err != nil {
			t.Fatal(err)
		}
		// As a checkout with core.autocrlf has it.
		put(name, strings.ReplaceAll(string(out[name]), "\n", "\r\n"))
	}
	put(edited, "mine\n")

	res, err := RefreshUntouched(dir, false)
	if err != nil || !res.NoRecord || !slices.Contains(res.Changed, skill) || !slices.Contains(res.Changed, page) ||
		!slices.Contains(res.Kept, edited) || len(res.Changed) != 2 {
		t.Errorf("res %+v err %v", res, err)
	}
	if body, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(edited))); string(body) != "mine\n" {
		t.Errorf("the edited file was overwritten: %q", body)
	}
}

// The page's files as the version before this one wrote them, in a project with no record, are all written again: none
// is taken for a person's edit, which would hold the whole page back.
func TestAPageFromBeforeThisVersionIsRefreshedWithoutARecord(t *testing.T) {
	dir := t.TempDir()
	record := "id = \"x\"\ntitle = \"X\"\npublisher = \"P\"\nbuild = \"1\"\nrights = \"P\"\nowner = \"o\"\nprefix = \"x\"\n" +
		"flags = \"-O2\"\ncompiler = \"msvc-7.1\"\nexe = \"X.EXE\"\ncode_end = \"0x401000\"\nsha256 = [\"00\"]\n"
	if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(filepath.FromSlash(RecordFile))), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(RecordFile)), []byte(record), 0o600); err != nil {
		t.Fatal(err)
	}
	options, err := recordedOptions(dir)
	if err != nil {
		t.Fatal(err)
	}
	before := map[string]string{"site/index.html": "20e2a9759bef.old", "site/main.js": "7cc6641ed5e0.old",
		"site/style.css": "e39665328c6a.old"}
	if err := os.MkdirAll(filepath.Join(dir, "site"), 0o750); err != nil {
		t.Fatal(err)
	}
	for name, snapshot := range before {
		body, err := history.ReadFile(path.Join(historyDir(name), snapshot))
		if err != nil {
			t.Fatal(err)
		}
		out, err := fill(map[string][]byte{name: body}, values(options, 0))
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(name)), out[name], 0o600); err != nil {
			t.Fatal(err)
		}
	}
	res, err := RefreshUntouched(dir, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"site/index.html", "site/main.js"} { // the style sheet did not change
		if !slices.Contains(res.Changed, name) || slices.Contains(res.Kept, name) {
			t.Errorf("%s: %+v", name, res)
		}
	}
}

// TestEveryEarlierTemplateStillFills: one that names a value this version no longer has would silently match nothing.
func TestEveryEarlierTemplateStillFills(t *testing.T) {
	o := Options{Target: Target{Name: "X.EXE"}}
	err := fs.WalkDir(history, "history", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := history.ReadFile(p)
		if err != nil {
			return err
		}
		_, err = fill(map[string][]byte{p: body}, values(o, 0))
		return err
	})
	if err != nil {
		t.Error(err)
	}
}
