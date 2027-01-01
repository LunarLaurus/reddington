package gate

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// RefusedError reports a source the gate refuses before compiling.
type RefusedError struct {
	// Token is what was found.
	Token string
	// Detail is the file the finding is in, when it is known.
	Detail string
}

func (e *RefusedError) Error() string {
	if e.Detail != "" {
		return fmt.Sprintf("source refused: %s contains %s", e.Detail, e.Token)
	}
	return "source refused: it contains " + e.Token
}

// forbiddenWords are identifiers that let a source place instructions or bytes itself instead of describing behaviour.
var forbiddenWords = map[string]bool{
	"asm": true, "__asm": true, "__asm__": true, "__section__": true,
	"INCLUDE_ASM": true, "INCLUDE_RODATA": true, "GLOBAL_ASM": true,
}

// forbiddenSubstrings are refused wherever they appear.
var forbiddenSubstrings = []string{".byte", ".word"}

// maxScanFile is the largest source or header the scan reads; a larger one is refused.
const maxScanFile = 4 << 20

// allowedPragmas are the only #pragma directives a source may use, besides what the compiler's entry allows.
var allowedPragmas = map[string]bool{"pack": true, "once": true}

var (
	pragmaRe    = regexp.MustCompile(`(?m)^[ \t\f\v]*#[ \t\f\v]*pragma(?:[ \t\f\v]+|$)([A-Za-z_0-9]*).*$`)
	includeRe   = regexp.MustCompile(`(?m)^[ \t\f\v]*#[ \t\f\v]*include[ \t\f\v]*(.*)$`)
	wordRe      = regexp.MustCompile(`[A-Za-z0-9_]+`)
	importRe    = regexp.MustCompile(`(?m)^[ \t\f\v]*#[ \t\f\v]*import\b`)
	spliceRe    = regexp.MustCompile(`\\[ \t\f\v]*\n`)
	directiveRe = regexp.MustCompile(`(?m)^[ \t\f\v]*#.*$`)
	// A line marker a preprocessor writes: # 12 "file.c" 1
	markerRe = regexp.MustCompile(`^[ \t\f\v]*#[ \t\f\v]*(line[ \t]+)?[0-9]+([ \t]+"(\\.|[^"\\\n])*")?([ \t]+[0-9]+)*[ \t\f\v]*$`)
	// A comment, or a string or character literal, which is matched so that a "//" inside one starts no comment.
	commentRe = regexp.MustCompile(`(?s)/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`)
)

// splice writes a source with one kind of line end, its continued lines joined and the "??=" and "%:" spellings of "#"
// replaced.
func splice(src []byte) string {
	text := strings.NewReplacer("\r\n", "\n", "\r", "\n").Replace(string(src))
	text = spliceRe.ReplaceAllString(text, "")
	return strings.NewReplacer("??=", "#", "%:", "#").Replace(text)
}

// normalise is a spliced source with its comments turned into a space, so that a directive or a word cannot hide behind
// one.
func normalise(text string) string {
	return commentRe.ReplaceAllStringFunc(text, func(m string) string {
		if m[0] == '/' {
			return " "
		}
		return m
	})
}

// scanText checks one file for forbidden words and disallowed pragmas and returns the files it includes. why is the
// reason for refusing it, or "" when it is clean. Comments and strings are scanned for words too: the check is
// deliberately blunt. pragmas are the compiler's own allowed pragmas, which emit no code.
func scanText(src []byte, pragmas map[string]bool) (includes []string, why string) {
	// "??/" is a backslash where trigraphs are read, so it can continue a line the scan would not join.
	if strings.Contains(string(src), "??/") {
		return nil, fmt.Sprintf("the trigraph %q", "??/")
	}
	spliced := splice(src)
	norm := normalise(spliced)
	if importRe.MatchString(spliced) || importRe.MatchString(norm) {
		return nil, "an #import"
	}
	// An allowed pragma is taken out whole, so that the word it is named by is not refused where it does nothing.
	strip := func(text string) string {
		return pragmaRe.ReplaceAllStringFunc(text, func(line string) string {
			if pragmas[pragmaRe.FindStringSubmatch(line)[1]] {
				return ""
			}
			return line
		})
	}
	for _, text := range []string{strip(string(src)), strip(norm)} {
		for _, s := range forbiddenSubstrings {
			if strings.Contains(text, s) {
				return nil, fmt.Sprintf("the forbidden token %q", s)
			}
		}
		attributes := strings.Contains(text, "__attribute")
		for _, w := range wordRe.FindAllString(text, -1) {
			if forbiddenWords[w] || (attributes && w == "section") {
				return nil, fmt.Sprintf("the forbidden token %q", w)
			}
		}
	}
	for _, m := range pragmaRe.FindAllStringSubmatch(strip(norm), -1) {
		if !allowedPragmas[m[1]] {
			return nil, fmt.Sprintf("the pragma %q", "#pragma "+m[1])
		}
	}
	// Both texts are read for includes: a preprocessor that pairs quotes and comments another way than this scan does
	// still finds no file here that was not followed.
	for _, m := range append(includeRe.FindAllStringSubmatch(spliced, -1), includeRe.FindAllStringSubmatch(norm, -1)...) {
		// A comment may sit between the directive and its operand, or follow it.
		name, why := includeName(strings.TrimSpace(commentRe.ReplaceAllStringFunc(m[1], func(c string) string {
			if c[0] == '/' {
				return " "
			}
			return c
		})))
		if why != "" {
			return nil, why
		}
		includes = append(includes, name)
	}
	return includes, ""
}

// includeName reads the operand of an #include line. An operand that is a macro, an absolute path or a path with a ".."
// segment is refused: the gate could not tell which file it reads.
func includeName(operand string) (name, why string) {
	if operand == "" || (operand[0] != '"' && operand[0] != '<') {
		return "", fmt.Sprintf("an #include whose operand %q is not a quoted or angle-bracket path", operand)
	}
	closer := byte('"')
	if operand[0] == '<' {
		closer = '>'
	}
	end := strings.IndexByte(operand[1:], closer)
	if end < 0 {
		return "", fmt.Sprintf("an unterminated #include %q", operand)
	}
	p := strings.ReplaceAll(operand[1:1+end], "\\", "/")
	if strings.HasPrefix(p, "/") || (len(p) > 1 && p[1] == ':') {
		return "", fmt.Sprintf("an #include of the absolute path %q", p)
	}
	// Windows drops dots and spaces from the end of a name, so a segment ending in one may name another file, or "..".
	for _, seg := range strings.Split(p, "/") {
		if seg != "." && strings.TrimRight(seg, ". ") != seg {
			return "", fmt.Sprintf("an #include of a path with a segment ending in a dot or a space: %q", p)
		}
	}
	return p, ""
}

// scanExpanded checks the preprocessor's output: a name pasted together from halves is whole there. It returns the reason
// for refusing it, or "". A directive other than a line marker or a pragma was written by a macro, and a compiler that
// reads the text again would obey it.
func scanExpanded(text []byte, pragmas map[string]bool) string {
	lines := strings.Split(splice(text), "\n")
	for i, line := range lines {
		if markerRe.MatchString(line) {
			lines[i] = ""
		}
	}
	code := strings.Join(lines, "\n")
	for _, t := range []string{code, normalise(code)} {
		for _, d := range directiveRe.FindAllString(t, -1) {
			if !pragmaRe.MatchString(d) {
				return fmt.Sprintf("the directive %q", strings.TrimSpace(d))
			}
		}
	}
	_, why := scanText([]byte(code), pragmas)
	return why
}

// ScanCompile reads source and every file it can include from the tree, and refuses the first one the gate does not
// accept. An include is looked for beside the including file and in every include directory, and each file found is
// read, whatever conditionals surround the line; the top of the tree and the source's own directory are looked in too.
// Files the tree does not hold are the compiler's own. It returns the files it read, by their path. The rest of the
// tree is not read: a decompilation project holds assembly for the functions still to match, and the compiler never
// sees it.
func ScanCompile(source string, includeDirs []string, pragmas map[string]bool) (map[string][]byte, error) {
	files := map[string][]byte{}
	seen := map[string]bool{}
	queue := []string{path.Clean(filepath.ToSlash(source))}
	look := append([]string{".", path.Dir(queue[0])}, includeDirs...)
	for len(queue) > 0 {
		file := queue[0]
		queue = queue[1:]
		if seen[file] {
			continue
		}
		seen[file] = true
		raw, err := readSource(file)
		// A candidate that does not exist is not read by the compiler either. The source itself must exist.
		if errors.Is(err, fs.ErrNotExist) && len(seen) > 1 {
			continue
		}
		if err != nil {
			return nil, err
		}
		includes, why := scanText(raw, pragmas)
		if why != "" {
			return nil, &RefusedError{Token: why, Detail: file}
		}
		files[file] = raw
		for _, name := range includes {
			queue = append(queue, path.Join(path.Dir(file), name))
			for _, d := range look {
				queue = append(queue, path.Join(filepath.ToSlash(d), name))
			}
		}
	}
	return files, nil
}

// readSource reads a file of the tree that the compiler may read. One that resolves outside the tree is refused.
func readSource(file string) ([]byte, error) {
	st, err := os.Stat(file)
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", file, err)
	}
	if st.IsDir() {
		return nil, fmt.Errorf("scan %s: %w", file, fs.ErrNotExist)
	}
	if err := checkInsideTree(file); err != nil {
		return nil, &RefusedError{Token: "a link that leaves the tree", Detail: file} //nolint:gosec // G101: not a credential
	}
	if st.Size() > maxScanFile {
		return nil, &RefusedError{Token: "an oversize file (over 4 MiB)", Detail: file}
	}
	raw, err := os.ReadFile(file) //nolint:gosec // G304: the file was checked to lie inside the scratch tree
	if err != nil {
		return nil, fmt.Errorf("scan %s: %w", file, err)
	}
	return raw, nil
}
