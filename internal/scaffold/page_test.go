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

// TestOneKeptFileOfThePageHoldsBackTheRest edits each kind of page file in turn: no other page file is written, the
// files outside the page still are, and with nothing edited the whole page is refreshed.
func TestOneKeptFileOfThePageHoldsBackTheRest(t *testing.T) {
	const (
		skill   = ".claude/skills/reddington/SKILL.md"
		program = "programs/y/tools/progress.py"
	)
	page := []string{"site/index.html", "site/main.js", "site/style.css", "tools/progress.py", program}
	record := "id = \"x\"\ntitle = \"X\"\npublisher = \"P\"\nbuild = \"1\"\nrights = \"P\"\nowner = \"o\"\nprefix = \"x\"\n" +
		"flags = \"-O2\"\ncompiler = \"msvc-7.1\"\nexe = \"X.EXE\"\ncode_end = \"0x401000\"\nsha256 = [\"00\", \"11\"]\n" +
		"[[program]]\ntitle = \"Y\"\nexe = \"Y.EXE\"\nprefix = \"y\"\ncompiler = \"msvc-7.1\"\nflags = \"-O2\"\n" +
		"code_end = \"0x401000\"\n"
	for _, edited := range append([]string{""}, page...) {
		t.Run("edited "+edited, func(t *testing.T) {
			dir := t.TempDir()
			put := func(name, body string) {
				p := filepath.Join(dir, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			get := func(name string) string {
				body, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
				if err != nil {
					t.Fatal(err)
				}
				return string(body)
			}
			put(RecordFile, record)
			// Every file as an older version wrote it, then one edited by a person.
			recorded := map[string]string{}
			for _, name := range append([]string{skill}, page...) {
				put(name, "old\n")
				recorded[name] = contentHash([]byte("old\n"))
			}
			put(WrittenFile, string(marshalWritten(recorded)))
			if edited != "" {
				put(edited, "mine\n")
			}

			for _, check := range []bool{true, false} {
				res, err := RefreshUntouched(dir, check)
				if err != nil {
					t.Fatal(err)
				}
				if !slices.Contains(res.Changed, skill) {
					t.Errorf("check=%v: a file outside the page must still be refreshed: %+v", check, res)
				}
				for _, name := range page {
					switch {
					case edited == "":
						if !slices.Contains(res.Changed, name) || len(res.Held) != 0 || res.HeldFor != "" {
							t.Errorf("check=%v: %s must be refreshed: %+v", check, name, res)
						}
					case name != edited:
						if slices.Contains(res.Changed, name) || !slices.Contains(res.Held, name) || res.HeldFor != edited {
							t.Errorf("check=%v: %s must be held for %s: %+v", check, name, edited, res)
						}
						if get(name) != "old\n" {
							t.Errorf("check=%v: %s was written", check, name)
						}
					}
				}
				if check && get(skill) != "old\n" {
					t.Fatal("a check wrote a file")
				}
			}
		})
	}
}

// TestEveryVersionOfAScriptHasWhatItsCallersUse: a workflow, a hook or a script may be refreshed while the script it
// calls is kept at an older version, and the other way round. That is safe only while every version of a script takes
// every option a current caller passes and defines every name a current caller imports. A change that breaks this has to
// hold the two files back together, as the page's files are.
func TestEveryVersionOfAScriptHasWhatItsCallersUse(t *testing.T) {
	read := func(name string) string {
		body, err := templates.ReadFile("templates/common/" + name)
		if err != nil {
			t.Fatal(err)
		}
		return string(body)
	}
	needs := map[string][]string{} // script to the text each version of it must hold
	call := regexp.MustCompile(`(tools/[a-z_]+\.py)"?((?:[ \t]+[^ \t\n|&;]+)*)`)
	flag := regexp.MustCompile(`(?:^|[ \t])(--[a-z-]+)`)
	for _, caller := range []string{".github/workflows/check.yml", ".github/workflows/pages.yml",
		".githooks/pre-commit"} {
		for _, line := range strings.Split(read(caller), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range call.FindAllStringSubmatch(line, -1) {
				for _, f := range flag.FindAllStringSubmatch(m[2], -1) {
					needs[m[1]] = append(needs[m[1]], `add_argument("`+f[1]+`"`)
				}
			}
		}
	}
	for _, m := range regexp.MustCompile(`progress\.([a-z_]+)\(`).FindAllStringSubmatch(read("tools/function_list.py"), -1) {
		needs["tools/progress.py"] = append(needs["tools/progress.py"], "\ndef "+m[1]+"(")
	}
	for script, count := range map[string]int{"tools/progress.py": 3, "tools/function_list.py": 1,
		"tools/public_check.py": 2, "tools/publish_pages.py": 2} {
		if len(needs[script]) < count {
			t.Errorf("%s: found only %v; the reading of the callers is broken", script, needs[script])
		}
	}
	for script, want := range needs {
		versions := map[string]string{"current": read(script)}
		entries, err := fs.ReadDir(history, historyDir(script))
		if err != nil {
			entries = nil // the script has had one version
		}
		for _, e := range entries {
			body, err := history.ReadFile(path.Join(historyDir(script), e.Name()))
			if err != nil {
				t.Fatal(err)
			}
			versions[e.Name()] = string(body)
		}
		for version, body := range versions {
			for _, text := range want {
				if !strings.Contains(body, text) {
					t.Errorf("%s (%s) lacks %q, which a current file uses", script, version, strings.TrimSpace(text))
				}
			}
		}
	}
}
