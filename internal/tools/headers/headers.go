// Package headers reads the `// 0xVA MATCH flags=... size=N` header lines of a decompilation project's sources. The headers
// are the single source of truth for what is matched: the function list, the progress report and the checks all read them
// through this package. It is the Go form of the header code of the scaffold's tools/progress.py.
package headers

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Header is one parsed header line.
type Header struct {
	// VA is the function's address.
	VA uint32
	// State is MATCH, OPEN or STUB.
	State string
	// Flags are the compiler switches, empty when the line gives none.
	Flags string
	// Size is the function's length in bytes; HasSize is false when the line gives none.
	Size    int
	HasSize bool
	// Behind is the length of the code that follows the function inside its symbol (behind=N), 0 when the line gives none.
	Behind int
}

// Entry is a source file and one of its headers, or no header when the file has none.
type Entry struct {
	// Path is the file's path as found under the source folder.
	Path string
	// Header is nil when the file has no header line.
	Header *Header
}

var headerLine = regexp.MustCompile(`^//\s*(0x[0-9a-fA-F]{8})\s+(MATCH|OPEN|STUB)\b(?:\s+flags=(.*?))?(?:\s+size=(\d+))?\s*$`)

// behindToken is the gate's behind=N, which says how many bytes of the file's own code follow the function. It stands
// anywhere after the state.
var behindToken = regexp.MustCompile(`\s+behind=(\d+)\b`)

// bare is a header line without its surrounding blanks and its behind= token.
func bare(line string) string { return behindToken.ReplaceAllString(strings.TrimSpace(line), "") }

// FromAsm turns the `;` comment of an assembly source into the `//` form, so that the same parsers read its header. It
// returns "" for a line that is not a `;` comment.
func FromAsm(line string) string {
	rest, ok := strings.CutPrefix(strings.TrimSpace(line), ";")
	if !ok {
		return ""
	}
	return "//" + rest
}

// Parse parses one header line, or returns nil when the line is not a header.
func Parse(line string) *Header {
	m := headerLine.FindStringSubmatch(bare(line))
	if m == nil {
		return nil
	}
	va, err := strconv.ParseUint(m[1][2:], 16, 32)
	if err != nil {
		return nil
	}
	h := &Header{VA: uint32(va), State: m[2], Flags: strings.TrimSpace(m[3])} //nolint:gosec // G115: limited to 32 bits above
	if m[4] != "" {
		n, err := strconv.Atoi(m[4])
		if err != nil {
			return nil
		}
		h.Size, h.HasSize = n, true
	}
	if b := behindToken.FindStringSubmatch(line); b != nil {
		h.Behind, _ = strconv.Atoi(b[1]) // out of range is the gate's to refuse; it counts for no catch block here
	}
	return h
}

// Lines splits text as Python's read_text followed by splitlines does: every newline form becomes a line end first, then the
// separators splitlines also knows (vertical tab, form feed, the file, group and record separators, next line, and the
// line and paragraph separators) end a line too.
func Lines(text string) []string {
	text = strings.ReplaceAll(text, "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var out []string
	start := 0
	for i, r := range text {
		switch r {
		case '\n', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			out = append(out, text[start:i])
			start = i + len(string(r))
		}
	}
	if start < len(text) {
		out = append(out, text[start:])
	}
	return out
}

// IsSource says whether a file name is a source the project counts: .c or .cpp, in any case. A C compiler and a C++ compiler can
// give different bytes, so a project may need both.
func IsSource(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".c", ".cpp":
		return true
	}
	return false
}

// Scan reads every header line of every .c and .cpp file under src, in path order. A file with none gives one entry without a
// header.
func Scan(src string) ([]Entry, error) {
	var paths []string
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && IsSource(path) {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(paths, func(i, j int) bool { return lessParts(paths[i], paths[j]) })
	var entries []Entry
	for _, path := range paths {
		text, err := ReadText(path)
		if err != nil {
			return nil, err
		}
		found := false
		for _, line := range Lines(text) {
			if h := Parse(line); h != nil {
				entries = append(entries, Entry{path, h})
				found = true
			}
		}
		if !found {
			entries = append(entries, Entry{path, nil})
		}
	}
	return entries, nil
}

// ScanAsm reads every header line of every .asm file under src, in path order. A header there is a `;` comment. A file
// with none gives no entry: not every assembly file of a project is a function's source.
func ScanAsm(src string) ([]Entry, error) {
	var entries []Entry
	err := filepath.WalkDir(src, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.EqualFold(filepath.Ext(path), ".asm") {
			return err
		}
		text, err := ReadText(path)
		if err != nil {
			return err
		}
		for _, line := range Lines(text) {
			if h := Parse(FromAsm(line)); h != nil {
				entries = append(entries, Entry{path, h})
			}
		}
		return nil
	})
	return entries, err
}

// ReadText reads a file as UTF-8, replacing bytes that are not valid.
func ReadText(path string) (string, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: a source file of the project
	if err != nil {
		return "", err
	}
	return strings.ToValidUTF8(string(data), string(rune(0xFFFD))), nil
}

// lessParts orders paths by their parts, folder by folder, as pathlib orders them.
func lessParts(a, b string) bool {
	pa, pb := strings.Split(filepath.ToSlash(a), "/"), strings.Split(filepath.ToSlash(b), "/")
	for i := 0; i < len(pa) && i < len(pb); i++ {
		if pa[i] != pb[i] {
			return pa[i] < pb[i]
		}
	}
	return len(pa) < len(pb)
}

// FileVA is the address in a name of the form PREFIX_ADDRESS.c or PREFIX_ADDRESS.cpp, in any case: the file of a function that
// has one of its own.
func FileVA(prefix, name string) (uint32, bool) {
	rx := regexp.MustCompile(`(?i)` + regexp.QuoteMeta(prefix) + `_([0-9a-f]{8})\.(?:c|cpp)$`)
	m := rx.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	va, err := strconv.ParseUint(m[1], 16, 32)
	return uint32(va), err == nil //nolint:gosec // G115: limited to 32 bits above
}

// DropSuperseded splits off the PREFIX_ADDRESS files whose one function also stands in a file that holds several
// functions. Such a function is counted once, in the larger file. Two other files with the same address stay a problem.
func DropSuperseded(prefix string, entries []Entry) (kept, old []Entry) {
	perFile := map[string]int{}
	for _, e := range entries {
		perFile[e.Path]++
	}
	grown := map[uint32]bool{}
	for _, e := range entries {
		if e.Header != nil && perFile[e.Path] > 1 && e.Header.State == "MATCH" {
			grown[e.Header.VA] = true
		}
	}
	for _, e := range entries {
		_, isOwn := FileVA(prefix, filepath.Base(e.Path))
		if e.Header != nil && perFile[e.Path] == 1 && isOwn && grown[e.Header.VA] {
			old = append(old, e)
		} else {
			kept = append(kept, e)
		}
	}
	return kept, old
}
