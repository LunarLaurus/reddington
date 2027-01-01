package gate

import (
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// The tree scan reads the sources as written, but the compiler reads them as the preprocessor leaves them: a macro can
// paste a forbidden word together (a##b), a compiler header can carry such a macro, and a backslash at a line's end joins
// two halves of a word. So every C and C++ compile is also preprocessed by the compiler's own preprocessor, with the same
// switches, and that text is held to the word rules: a forbidden word stands there only when it is written on the very
// line, of a scanned source or of a compiler header, that the text says it came from.

// preprocessor is a family whose compiler can write a source as it reads it after preprocessing.
type preprocessor interface {
	// Preprocess turns the compile command's arguments into those that preprocess only. out is the file to write, as
	// the program is given it. It returns the program beside the compiler to run instead ("" for the compiler itself),
	// its arguments, and whether the text goes to out or to the standard output.
	Preprocess(recompiled bool, args []string, out string) (sibling string, ppArgs []string, toFile bool)
}

// assembler is a family that assembles. It has no preprocessor, whatever methods the C family it builds on lends it: what
// it would build a word with (macros, equates, includes) its CheckSource refuses, so the source is read as written.
type assembler interface {
	sourceChecker
	// Assembles marks the family.
	Assembles()
}

// preprocessorOf returns the family's preprocessor, if it has one.
func preprocessorOf(fam compilerFamily) (preprocessor, bool) {
	if _, ok := fam.(assembler); ok {
		return nil, false
	}
	pp, ok := fam.(preprocessor)
	return pp, ok
}

// scratchExpanded is the preprocessed text of one compile, inside its scratch directory. The name is a DOS name, which
// is all a 16-bit compiler writes.
const scratchExpanded = "pp.i"

var (
	lineMarkerRe = regexp.MustCompile(`^#line (\d+) "(.*)"\s*$`)
	// prefixedRe is a line of Borland's preprocessor, which starts every line with its file and line.
	prefixedRe = regexp.MustCompile(`^(.+?) (\d+): ?(.*)$`)
)

// expandedScan holds one compile's preprocessed text against the files it names.
type expandedScan struct {
	// prefixed is set for a preprocessor that starts every line with its file and line instead of writing markers.
	prefixed bool
	// workDir is the directory the preprocessor ran in, or "" for the tree itself.
	workDir string
	// compilerDir is the compiler's folder on this machine.
	compilerDir string
	// drives maps a lower-case DOS drive ("c:") of the program to a folder of this machine.
	drives map[string]string
	files  map[string][]string
}

// check refuses the preprocessed text of source when it holds a forbidden word or pragma that no file wrote. Anything
// that cannot be traced to a line of a scanned source or of a compiler header counts as unwritten.
func (s *expandedScan) check(text []byte, source string) error {
	var (
		file    string
		line    int
		sources bool
		base    = strings.ToLower(path.Base(slashClean(source)))
	)
	for _, raw := range strings.Split(string(text), "\n") {
		raw = strings.TrimRight(raw, "\r")
		content := raw
		if m := lineMarkerRe.FindStringSubmatch(raw); m != nil {
			n, err := strconv.Atoi(m[1])
			if err != nil {
				return s.refuse("an unreadable line marker", raw)
			}
			file, line = strings.ReplaceAll(m[2], `\\`, `\`), n
			sources = sources || strings.ToLower(path.Base(strings.ReplaceAll(file, `\`, "/"))) == base
			continue
		}
		if m := prefixedRe.FindStringSubmatch(raw); s.prefixed && m != nil {
			n, err := strconv.Atoi(m[2])
			if err != nil {
				return s.refuse("an unreadable line number", raw)
			}
			file, line, content = m[1], n, m[3]
			sources = sources || strings.ToLower(path.Base(strings.ReplaceAll(file, `\`, "/"))) == base
			if why := s.judge(content, file, line); why != "" {
				return s.refuse(why, fmt.Sprintf("%s line %d", file, line))
			}
			continue
		}
		// Text before the first marker is what the program said about itself; the file name it echoes is no source text.
		if file == "" && strings.ToLower(strings.TrimSpace(content)) == base {
			continue
		}
		if why := s.judge(content, file, line); why != "" {
			return s.refuse(why, fmt.Sprintf("%s line %d", file, line))
		}
		line++
	}
	if !sources {
		return s.refuse("preprocessed text that does not name the source", source)
	}
	return nil
}

func (s *expandedScan) refuse(why, where string) error {
	return &RefusedError{Token: why, Detail: where, Rule: "the preprocessed source holds " + why}
}

// judge returns why one line of preprocessed text, said to come from line n of file, is refused, or "".
func (s *expandedScan) judge(content, file string, n int) string {
	words := forbiddenWords(content)
	pragma := ""
	if m := pragmaRe.FindStringSubmatch(content); m != nil && !allowedPragmas[m[1]] {
		pragma = m[1]
	}
	// A project header's library line (see libraryRe) stands in the preprocessed text as it was written.
	if pragma == "comment" && file != "" && !isSourceFile(strings.ReplaceAll(file, `\`, "/")) && libraryRe.MatchString(content) {
		pragma = ""
	}
	if len(words) == 0 && pragma == "" {
		return ""
	}
	lines, compilerHeader := s.lines(file)
	written := ""
	if n >= 1 && n <= len(lines) {
		written = lines[n-1]
	}
	// A compiler header sets pragmas of its own; a source's pragma is judged by what the preprocessor made of it.
	if pragma != "" && !compilerHeader {
		return fmt.Sprintf("the pragma %q", "#pragma "+pragma)
	}
	have := map[string]bool{}
	for _, w := range forbiddenWords(written) {
		have[wordClass(w)] = true
	}
	for _, w := range words {
		if !have[wordClass(w)] {
			return fmt.Sprintf("the forbidden token %q that no file writes there", w)
		}
	}
	return ""
}

// wordClass makes the spellings of inline assembly one word: compiler headers define one as another.
func wordClass(w string) string {
	if inList(asmWords, w) {
		return "asm"
	}
	return w
}

// forbiddenWords returns the words of text that no source may hold freely.
func forbiddenWords(text string) []string {
	var out []string
	for i := 0; i < len(text); {
		if !isIdentByte(text[i]) {
			i++
			continue
		}
		j := i
		for j < len(text) && isIdentByte(text[j]) {
			j++
		}
		if w := text[i:j]; inList(alwaysForbidden, w) || inList(basedWords, w) || inList(asmWords, w) {
			out = append(out, w)
		}
		i = j
	}
	return out
}

// lines returns the lines of the file a marker names, when it is a scanned source of the tree or a file of the compiler,
// and whether it is the compiler's. Any other file has none.
func (s *expandedScan) lines(marker string) ([]string, bool) {
	p := strings.ReplaceAll(marker, `\`, "/")
	if len(p) >= 2 && p[1] == ':' {
		if dir, ok := s.drives[strings.ToLower(p[:2])]; ok {
			p = dir + "/" + strings.TrimLeft(p[2:], "/")
		}
	}
	host := filepath.FromSlash(p)
	if !filepath.IsAbs(host) {
		host = filepath.Join(s.workDir, host)
	}
	host, err := filepath.Abs(host)
	if err != nil {
		return nil, false
	}
	var root string
	compiler := false
	if r, ok := foldedUnder(s.compilerDir, host); ok {
		root, host, compiler = s.compilerDir, r, true
	} else {
		dir := s.workDir
		if dir == "" {
			dir = "."
		}
		r, ok := foldedUnder(dir, host)
		if !ok {
			r, ok = foldedUnder(".", host)
			dir = "."
		}
		if !ok || !sourceExts[strings.ToLower(path.Ext(r))] {
			return nil, false
		}
		root, host = dir, r
	}
	key := root + "\x00" + host
	if lines, ok := s.files[key]; ok {
		return lines, compiler
	}
	full, ok := foldedPath(root, host)
	if !ok {
		return nil, false
	}
	raw, err := os.ReadFile(full) //nolint:gosec // G304: a source of the tree or a header of the compiler, just checked
	if err != nil {
		return nil, false
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	s.files[key] = lines
	return lines, compiler
}

// foldedUnder returns host (absolute) relative to root, with forward slashes, when it lies inside, comparing without regard to
// case as the compiler's file system does.
func foldedUnder(root, host string) (string, bool) {
	abs, err := filepath.Abs(root)
	if err != nil {
		return "", false
	}
	abs, host = filepath.ToSlash(abs), filepath.ToSlash(host)
	abs = strings.TrimRight(abs, "/") + "/"
	if len(host) <= len(abs) || !strings.EqualFold(host[:len(abs)], abs) {
		return "", false
	}
	return host[len(abs):], true
}

// foldedPath finds rel (forward slashes) under root without regard to case. An exact name wins.
func foldedPath(root, rel string) (string, bool) {
	exact := filepath.Join(root, filepath.FromSlash(rel))
	if st, err := os.Stat(exact); err == nil && !st.IsDir() {
		return exact, true
	}
	return foldedFile(root, rel)
}

var (
	// lineDirectiveRe is a #line in any spelling: it names any file and line for what follows, so the preprocessed text of
	// a source that has one could not be traced.
	lineDirectiveRe = regexp.MustCompile(`(?s)(?:#|%:|\?\?=)(?:[ \t]|/\*.*?\*/)*line\b`)
	// numberDirectiveRe is the short form of the same, # 12 "file".
	numberDirectiveRe = regexp.MustCompile(`(?m)(?:^|\*/)[ \t]*(?:#|%:|\?\?=)[ \t]*[0-9]`)
	spliceRe          = regexp.MustCompile(`(?:\\|\?\?/)[ \t]*\r?\n`)
	directiveSpellRe  = regexp.MustCompile(`(?m)^(?:[ \t]|/\*.*?\*/)*(?:#|%:|\?\?=)(?:[ \t]|/\*.*?\*/)*`)
)

// joinedDirectives is text with its continued lines joined and every spelling of a directive's start written as "#".
func joinedDirectives(text string) string {
	return directiveSpellRe.ReplaceAllString(spliceRe.ReplaceAllString(text, ""), "#")
}

// includedName returns the path an #include operand names and whether it is in angle brackets.
func includedName(operand string) (string, bool) {
	operand = strings.TrimSpace(operand)
	if len(operand) < 2 {
		return "", false
	}
	closer, angle := byte('"'), operand[0] == '<'
	if angle {
		closer = '>'
	} else if operand[0] != '"' {
		return "", false
	}
	end := strings.IndexByte(operand[1:], closer)
	if end < 0 {
		return "", false
	}
	return strings.ReplaceAll(operand[1:1+end], `\`, "/"), angle
}

// unscannedInclude judges the name of an #include: the tree scan reads only files with a source extension, so no other
// may be included. A compiler header without an extension is included in angle brackets.
func unscannedInclude(operand string) string {
	name, angle := includedName(operand)
	if name == "" {
		return ""
	}
	ext := strings.ToLower(path.Ext(name))
	if sourceExts[ext] || ext == "" && angle {
		return ""
	}
	return fmt.Sprintf("an #include of %q, which the scan does not read", name)
}

// treeHolds reports whether the tree has a file at rel, without regard to case.
func treeHolds(root, rel string) bool {
	if !fs.ValidPath(rel) {
		return false
	}
	_, ok := foldedPath(root, rel)
	return ok
}
