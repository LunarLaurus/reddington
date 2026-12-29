package scaffold

import (
	"os"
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
		skill = ".claude/skills/reddington/SKILL.md"
	)
	page := []string{"site/index.html", "site/main.js", "site/style.css"}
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

// TestEveryCommandATemplateRunsExists reads the commands the workflows and the hook run: each is one "reddington
// tools" has, and takes every option given.
func TestEveryCommandATemplateRunsExists(t *testing.T) {
	call := regexp.MustCompile(`reddington"? tools ([a-z-]+)((?:[ \t]+[^ \t\n|&;']+)*)`)
	flag := regexp.MustCompile(`(?:^|[ \t])(--[a-z0-9-]+)`)
	found := 0
	for _, caller := range []string{".github/workflows/check.yml", ".github/workflows/pages.yml",
		".githooks/pre-commit"} {
		body, err := templates.ReadFile("templates/common/" + caller)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			if strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue
			}
			for _, m := range call.FindAllStringSubmatch(line, -1) {
				found++
				help, errs, code := toolIn(t, t.TempDir(), m[1], "--help")
				if code != 0 {
					t.Fatalf("%s runs %q: exit %d, %s", caller, m[1], code, errs)
				}
				for _, f := range flag.FindAllStringSubmatch(m[2], -1) {
					if !strings.Contains(help, "  "+f[1][1:]) { // the help writes a flag with one dash
						t.Errorf("%s gives %s to %s, whose help does not list it:\n%s", caller, f[1], m[1], help)
					}
				}
			}
		}
	}
	if found != 6 {
		t.Errorf("found %d commands, want 6; the reading of the callers is broken", found)
	}
}
