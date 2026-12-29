package main

import (
	"regexp"
	"strconv"
	"strings"
)

// notesTitle is the heading of the section of a pull request's body that goes into the changelog and the release.
const notesTitle = "release notes"

var (
	comment = regexp.MustCompile(`(?s)<!--.*?-->`)
	// These four are those of the repository's Markdown check (internal/docslint), so that an entry never breaks it.
	fence     = regexp.MustCompile("^\\s*(```|~~~)")
	codeSpan  = regexp.MustCompile("(`+).+?`+")
	separator = regexp.MustCompile(`^\|?\s*:?-{3,}:?\s*(\|\s*:?-{3,}:?\s*)*\|?\s*$`)
	rawHTML   = regexp.MustCompile(`(?i)</?(br|table|tr|td|th|div|span|p|img|sup|sub|details|summary|b|i|u|font|center)\b[^>]*>`)
	version   = regexp.MustCompile(`^## v(\d+)\.(\d+)\.(\d+)\b`)
)

// heading reads an ATX heading line: its level and its text. A line that is no heading has level 0.
func heading(line string) (int, string) {
	level := len(line) - len(strings.TrimLeft(line, "#"))
	if level == 0 || level > 6 || !strings.HasPrefix(line[level:], " ") {
		return 0, ""
	}
	return level, strings.TrimSpace(line[level:])
}

// splitNotes parts a text into what stands outside its "## Release notes" section and what stands in it. The section ends at
// the next heading of level one or two. A heading inside a code block does not count.
func splitNotes(text string) (rest, section string) {
	var out, in []string
	inside, fenced := false, false
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			fenced = !fenced
		}
		if level, title := heading(line); !fenced && level > 0 && level <= 2 {
			inside = level == 2 && strings.EqualFold(title, notesTitle)
			if inside {
				continue
			}
		}
		if inside {
			in = append(in, line)
		} else {
			out = append(out, line)
		}
	}
	section = comment.ReplaceAllString(strings.Join(in, "\n"), "")
	return strings.TrimSpace(strings.Join(out, "\n")), strings.TrimSpace(section)
}

// releaseBody is the body of the Gitea release once the pull request's section is on it. A section already there is
// replaced, so a second run changes nothing.
func releaseBody(body, section string) string {
	rest, _ := splitNotes(body)
	return strings.TrimSpace(rest + "\n\n## Release notes\n\n" + section)
}

// entry is the changelog entry of one release: its heading, then the release's text with every heading one level or more
// below the entry's own.
func entry(tag, date, body string) string {
	lines := []string{"## " + tag + " - " + date, ""}
	opened := "" // the marker of the code block the line is in
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line = ascii(line)
		marker := fence.FindStringSubmatch(line)
		switch {
		case marker != nil && opened == "":
			opened = marker[1]
		case marker != nil:
			opened = ""
		case opened == "":
			level, title := heading(line)
			if level > 0 && title == tag {
				continue // the generated notes begin with the tag, which the entry's heading already says
			}
			if level > 0 && level < 3 {
				line = "### " + title
			}
			line = withoutHTML(line)
		}
		if line == "" && lines[len(lines)-1] == "" {
			continue
		}
		lines = append(lines, line)
	}
	if opened != "" {
		lines = append(lines, opened) // left open, it would swallow every entry below
	}
	return strings.TrimRight(strings.Join(evenTables(lines), "\n"), "\n") + "\n"
}

// punctuation is what people and editors type that plain ASCII has a spelling for.
var punctuation = strings.NewReplacer(
	"\u2018", "'", "\u2019", "'", "\u201a", "'", "\u2032", "'",
	"\u201c", `"`, "\u201d", `"`, "\u201e", `"`, "\u2033", `"`,
	"\u2010", "-", "\u2011", "-", "\u2012", "-", "\u2013", "-", "\u2014", "-", "\u2015", "-", "\u2212", "-",
	"\u2026", "...", "\u2022", "-", "\u00b7", "-", "\u00d7", "x",
	"\u2192", "->", "\u2190", "<-", "\u2194", "<->", "\u21d2", "=>",
	"\u2264", "<=", "\u2265", ">=", "\u2260", "!=",
	"\u00a0", " ", "\u200b", "", "\ufeff", "",
)

// ascii spells a line in plain ASCII, which the repository's Markdown check demands. What has no spelling becomes "?".
func ascii(line string) string {
	return strings.Map(func(r rune) rune {
		if r > 127 {
			return '?'
		}
		return r
	}, punctuation.Replace(line))
}

// withoutHTML puts square brackets on a line's HTML tags when one stands outside code, where the Markdown check refuses it.
func withoutHTML(line string) string {
	if !rawHTML.MatchString(codeSpan.ReplaceAllString(line, "")) {
		return line
	}
	return rawHTML.ReplaceAllStringFunc(line, func(tag string) string { return "[" + tag[1:len(tag)-1] + "]" })
}

// cells counts the cells of a pipe-table row, as the Markdown check does.
func cells(row string) int {
	body := strings.ReplaceAll(codeSpan.ReplaceAllString(row, "x"), `\|`, "x")
	body = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(body), "|"), "|")
	return len(strings.Split(body, "|"))
}

// evenTables puts a pipe table whose rows do not all have as many cells as its first into a code block: it is kept as
// written, and the Markdown check does not read it as a table.
func evenTables(lines []string) []string {
	var out, table []string
	opened := false
	flush := func() {
		for _, row := range table {
			if !separator.MatchString(strings.TrimSpace(row)) && cells(row) != cells(table[0]) {
				table = append(append([]string{"```"}, table...), "```")
				break
			}
		}
		out = append(out, table...)
		table = nil
	}
	for _, line := range lines {
		if fence.MatchString(line) {
			opened = !opened
		} else if !opened && strings.HasPrefix(strings.TrimSpace(line), "|") {
			table = append(table, line)
			continue
		}
		flush()
		out = append(out, line)
	}
	flush()
	return out
}

// versionOf reads the version of a heading line, and says whether it has one.
func versionOf(line string) ([3]int, bool) {
	var v [3]int
	m := version.FindStringSubmatch(line)
	if m == nil {
		return v, false
	}
	for i := range v {
		n, err := strconv.Atoi(m[i+1])
		if err != nil {
			return v, false
		}
		v[i] = n
	}
	return v, true
}

// older says whether version a is before version b.
func older(a, b [3]int) bool {
	for i := range a {
		if a[i] != b[i] {
			return a[i] < b[i]
		}
	}
	return false
}

// insert puts the entry of tag into the changelog, above the first entry that is of an earlier version or has no version.
// A changelog that already has an entry for tag is returned as it is.
func insert(log, tag, text string) string {
	want, ok := versionOf("## " + tag)
	lines := strings.SplitAfter(log, "\n")
	at, offset := -1, 0
	for _, line := range lines {
		if strings.HasPrefix(line, "## ") {
			have, numbered := versionOf(line)
			if numbered && ok && have == want {
				return log
			}
			if at < 0 && (!numbered || !ok || older(have, want)) {
				at = offset
			}
		}
		offset += len(line)
	}
	if at < 0 {
		return strings.TrimRight(log, "\n") + "\n\n" + text
	}
	return log[:at] + text + "\n" + log[at:]
}
