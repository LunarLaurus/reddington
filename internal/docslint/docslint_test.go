// Package docslint holds no code: its test checks the repository's Markdown files.
package docslint

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var (
	fence     = regexp.MustCompile("^\\s*(```|~~~)")
	codeSpan  = regexp.MustCompile("(`+).+?`+")
	rawHTML   = regexp.MustCompile(`(?i)</?(br|table|tr|td|th|div|span|p|img|sup|sub|details|summary|b|i|u|font|center)\b[^>]*>`)
	separator = regexp.MustCompile(`^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$`)
)

// repoRoot is the repository root, two levels above this package.
func repoRoot(t *testing.T) string {
	t.Helper()
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	return root
}

// markdownFiles lists every .md file under root, skipping .git and vendored or generated trees.
func markdownFiles(t *testing.T, root string) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "vendor", "testdata":
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(d.Name(), ".md") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// cells counts the cells of a pipe-table row, ignoring pipes inside inline code and escaped pipes.
func cells(row string) int {
	body := strings.ReplaceAll(codeSpan.ReplaceAllString(row, "x"), `\|`, "x")
	body = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(body), "|"), "|")
	return len(strings.Split(body, "|"))
}

// TestMarkdownIsPlainASCIIAndStandard keeps the docs to standard Markdown in plain ASCII: no other characters (box
// drawings, arrows, ellipses, dashes render badly in many viewers), no raw HTML in place of Markdown, and tables whose rows
// all have as many cells as their header.
func TestMarkdownIsPlainASCIIAndStandard(t *testing.T) {
	root := repoRoot(t)
	files := markdownFiles(t, root)
	if len(files) == 0 {
		t.Fatal("no Markdown files found: the check compared nothing")
	}
	for _, path := range files {
		data, err := os.ReadFile(path) //nolint:gosec // G304: the path comes from walking this repository
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(root, path)
		inFence, headerLine, headerCells := false, 0, 0
		for i, line := range strings.Split(string(data), "\n") {
			n := i + 1
			for _, r := range line {
				if r > 127 {
					t.Errorf("%s:%d: non-ASCII character %q: use plain ASCII", rel, n, r)
					break
				}
			}
			if fence.MatchString(line) {
				inFence, headerLine = !inFence, 0
				continue
			}
			if inFence {
				continue
			}
			if rawHTML.MatchString(codeSpan.ReplaceAllString(line, "")) {
				t.Errorf("%s:%d: raw HTML: use Markdown", rel, n)
			}
			row := strings.TrimSpace(line)
			switch {
			case !strings.HasPrefix(row, "|"):
				headerLine = 0
			case headerLine == 0:
				headerLine, headerCells = n, cells(row)
			case separator.MatchString(row):
			case cells(row) != headerCells:
				t.Errorf("%s:%d: table row has %d cells, its header (line %d) has %d", rel, n, cells(row), headerLine, headerCells)
			}
		}
	}
}
