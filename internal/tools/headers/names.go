// A guessed name is the real name of a function in its source, with a marker line directly above the definition that keeps
// the name the function had from its address, says where the name came from and how sure it is:
//
//	// fn_00401000 (src: GUESS, low)
//	int AddScore(int points)
//
// This is the marker of the Body Harvest decompilation's docs/naming-conventions.md.

package headers

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// Name is a function's guessed name and its marker.
type Name struct {
	// VA is the address the marker's fn_ADDRESS spells.
	VA uint32
	// Name is the name of the definition under the marker.
	Name string
	// Source is EXE (the program states the name), TRACE (runtime evidence) or GUESS (read from the code).
	Source string
	// Confidence is high, medium or low.
	Confidence string
}

var (
	markerLine = regexp.MustCompile(`^\s*// (fn_([0-9a-fA-F]{8})) \(src: (EXE|TRACE|GUESS), (high|medium|low)\)\s*$`)
	identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]{0,127}$`)
	// addressWord is a run of hex digits long enough to be an address; one with no digit in it is a word.
	addressWord = regexp.MustCompile(`[0-9a-fA-F]{8,}`)
	// attributes are the words with parentheses that may stand in front of a function's name.
	attributes = regexp.MustCompile(`\b(?:__declspec|__attribute__)\s*\((?:[^()]|\([^()]*(?:\([^()]*\))?[^()]*\))*\)`)
	lastName   = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*$`)
	qualifier  = regexp.MustCompile(`([A-Za-z_][A-Za-z0-9_]*)\s*::\s*$`)
)

// reserved are words no function can be named.
var reserved = map[string]bool{}

func init() {
	for _, w := range strings.Fields("asm auto bool break case catch char class const continue default delete do double " +
		"else enum extern false float for friend goto if inline int long namespace new operator private protected public " +
		"register return short signed sizeof static struct switch template this throw true try typedef union unsigned " +
		"virtual void volatile while wchar_t __asm __cdecl __stdcall __fastcall __declspec __int64 __try __except") {
		reserved[w] = true
	}
}

// Placeholder is the name a function has from its address.
func Placeholder(va uint32) string { return fmt.Sprintf("fn_%08x", va) }

// holdsAddress reports whether a name holds what reads as an address.
func holdsAddress(name string) bool {
	for _, run := range addressWord.FindAllString(name, -1) {
		if strings.ContainsAny(run, "0123456789") {
			return true
		}
	}
	return false
}

// CheckName says why a word cannot be a guessed name, or nil. A name made from an address is refused, as the gate and
// relink read an address from such a name.
func CheckName(name string) error {
	switch {
	case !identifier.MatchString(name) || reserved[name]:
		return fmt.Errorf("%q is not a C identifier", name)
	case strings.HasPrefix(name, "fn_") || strings.HasPrefix(name, "g_") || holdsAddress(name):
		return fmt.Errorf("%q reads as a name made from an address", name)
	}
	return nil
}

// Marker is the marker line of a guessed name.
func (n Name) Marker() string {
	return fmt.Sprintf("// %s (src: %s, %s)", Placeholder(n.VA), n.Source, n.Confidence)
}

// IsMarker reports whether a line is the marker of a guessed name.
func IsMarker(line string) bool { return markerLine.MatchString(strings.TrimRight(line, "\r\n")) }

// Check says why the name cannot be written, or nil.
func (n Name) Check() error {
	if err := CheckName(n.Name); err != nil {
		return err
	}
	if !markerLine.MatchString(n.Marker()) {
		return fmt.Errorf("the source must be EXE, TRACE or GUESS and the confidence high, medium or low")
	}
	return nil
}

// Names reads the guessed names of a source, in the order of their markers. A marker with no definition directly under it
// is an error, and so is a second marker for one address.
func Names(text string) ([]Name, error) {
	if !strings.Contains(text, " (src: ") {
		return nil, nil
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	code := strings.Split(codeOnly(strings.Join(lines, "\n")), "\n")
	var out []Name
	seen := map[uint32]bool{}
	for i, line := range lines {
		m := markerLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		va, err := strconv.ParseUint(m[2], 16, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		n := Name{VA: uint32(va), Source: m[3], Confidence: m[4]}
		// The definition's name stands before its first parenthesis, which may be some lines down.
		head := ""
		if i+1 < len(code) && strings.TrimSpace(code[i+1]) != "" {
			head = attributes.ReplaceAllString(strings.Join(code[i+1:min(i+9, len(code))], "\n"), " ")
		}
		if open := strings.IndexByte(head, '('); open >= 0 && !strings.ContainsAny(head[:open], ";{}") {
			if found := lastName.FindStringSubmatch(head[:open]); found != nil {
				n.Name = found[1]
			}
		}
		if n.Name == "" {
			return nil, fmt.Errorf("line %d: no function definition stands directly under the marker of %s", i+1, m[1])
		}
		if seen[n.VA] {
			return nil, fmt.Errorf("line %d: %s has a second marker", i+1, m[1])
		}
		seen[n.VA] = true
		out = append(out, n)
	}
	return out, nil
}

// NameOf is the guessed name the source gives the function at va.
func NameOf(text string, va uint32) (Name, bool, error) {
	names, err := Names(text)
	if err != nil {
		return Name{}, false, err
	}
	for _, n := range names {
		if n.VA == va {
			return n, true, nil
		}
	}
	return Name{}, false, nil
}

// Rename gives the function at n.VA the name n.Name in a source and writes its marker above the definition. The source may
// name the function by its address or by an earlier guess, or already by n.Name with no marker, as a rewrite that dropped
// comments leaves it. Every use of the old name in the source's code is changed; comments are left as they are.
func Rename(text string, n Name) (string, error) {
	if err := n.Check(); err != nil {
		return "", err
	}
	old, had, err := NameOf(text, n.VA)
	if err != nil {
		return "", err
	}
	crlf := strings.Contains(text, "\r\n")
	text = dropMarker(strings.ReplaceAll(text, "\r\n", "\n"), n.VA)
	from := Placeholder(n.VA)
	if had {
		from = old.Name
	}
	if from != n.Name && len(wordAt(codeOnly(text), from)) > 0 {
		if len(wordAt(codeOnly(text), n.Name)) > 0 {
			return "", fmt.Errorf("the source already uses the name %s", n.Name)
		}
		text = inSymbolLines(replaceWord(text, from, n.Name), from, n.Name)
	}
	lines := strings.Split(text, "\n")
	at, err := definitionLine(text, n.Name)
	if err != nil {
		return "", err
	}
	lines = append(lines[:at], append([]string{n.Marker()}, lines[at:]...)...)
	out := strings.Join(lines, "\n")
	if crlf {
		out = strings.ReplaceAll(out, "\n", "\r\n")
	}
	return out, nil
}

// Unname takes every guessed name out of a source: the markers go and the functions are named by their addresses again.
// A source used to draft another function must not hand its name on.
func Unname(text string) (string, error) {
	names, err := Names(text)
	if err != nil || len(names) == 0 {
		return text, err
	}
	for _, n := range names {
		text = inSymbolLines(replaceWord(dropMarker(text, n.VA), n.Name, Placeholder(n.VA)), n.Name, Placeholder(n.VA))
	}
	return text, nil
}

// ReplaceName changes the identifier old to now in a symbol, such as a compiler's spelling or a clean-up routine's
// `parent|cleanup:0`.
func ReplaceName(symbol, old, now string) string {
	return regexp.MustCompile(`(^|[^A-Za-z0-9_]|_)`+regexp.QuoteMeta(old)+`\b`).ReplaceAllString(symbol, "${1}"+now)
}

// inSymbolLines changes a renamed function's name in the lines that state a symbol.
func inSymbolLines(text, old, now string) string {
	lines := strings.SplitAfter(text, "\n")
	for i, line := range lines {
		if strings.HasPrefix(line, "// SYMBOL: ") || strings.HasPrefix(line, "// symbol=") {
			lines[i] = ReplaceName(line, old, now)
		}
	}
	return strings.Join(lines, "")
}

// dropMarker removes the marker lines of the function at va.
func dropMarker(text string, va uint32) string {
	lines := strings.SplitAfter(text, "\n")
	out := lines[:0]
	for _, line := range lines {
		if m := markerLine.FindStringSubmatch(strings.TrimRight(line, "\r\n")); m != nil && strings.EqualFold(m[1], Placeholder(va)) {
			continue
		}
		out = append(out, line)
	}
	return strings.Join(out, "")
}

// codeOnly is the text with every comment, string and character literal, and preprocessor line blanked. It keeps the
// length and the line ends, so that a place in it is the same place in the text.
func codeOnly(text string) string {
	out := []byte(text)
	blank := func(from, to int) {
		for i := from; i < to && i < len(out); i++ {
			if out[i] != '\n' && out[i] != '\r' {
				out[i] = ' '
			}
		}
	}
	lineStart := true
	for i := 0; i < len(text); {
		c := text[i]
		end := i + 1
		switch {
		case c == '/' && i+1 < len(text) && text[i+1] == '/', c == '#' && lineStart:
			if j := strings.IndexByte(text[i:], '\n'); j >= 0 {
				end = i + j
			} else {
				end = len(text)
			}
			blank(i, end)
		case c == '/' && i+1 < len(text) && text[i+1] == '*':
			if j := strings.Index(text[i+2:], "*/"); j >= 0 {
				end = i + 2 + j + 2
			} else {
				end = len(text)
			}
			blank(i, end)
		case c == '"' || c == '\'':
			for end < len(text) && text[end] != c && text[end] != '\n' {
				if text[end] == '\\' {
					end++
				}
				end++
			}
			blank(i+1, end)
			end++
		}
		switch {
		case c == '\n':
			lineStart = true
		case c != ' ' && c != '\t' && c != '\r':
			lineStart = false
		}
		if end > i+1 && end <= len(text) && text[end-1] == '\n' {
			lineStart = true
		}
		i = end
	}
	return string(out)
}

// wordAt is the places where word stands as a whole identifier.
func wordAt(code, word string) []int {
	var out []int
	for _, loc := range regexp.MustCompile(`\b`+regexp.QuoteMeta(word)+`\b`).FindAllStringIndex(code, -1) {
		out = append(out, loc[0])
	}
	return out
}

// replaceWord changes every use of the identifier old in the code of a source to now.
func replaceWord(text, old, now string) string {
	at := wordAt(codeOnly(text), old)
	var b strings.Builder
	last := 0
	for _, i := range at {
		b.WriteString(text[last:i])
		b.WriteString(now)
		last = i + len(old)
	}
	b.WriteString(text[last:])
	return b.String()
}

// definitions is the places in codeOnly text where a function of this name is defined at the top level.
func definitions(code, name string) []int {
	var found []int
	depth, done := 0, 0
	for _, at := range wordAt(code, name) {
		depth += strings.Count(code[done:at], "{") - strings.Count(code[done:at], "}")
		done = at
		rest := strings.TrimLeft(code[at+len(name):], " \t\r\n")
		if depth != 0 || !strings.HasPrefix(rest, "(") {
			continue
		}
		// A definition reaches its body before a semicolon; a declaration or a call does not.
		if i := strings.IndexAny(rest, "{;"); i >= 0 && rest[i] == '{' {
			found = append(found, at)
		}
	}
	return found
}

// Classes gives, for each definition of name at the top level of a source, the class written in front of it, or "" for a
// function that is no member.
func Classes(text, name string) []string {
	code := codeOnly(text)
	var out []string
	for _, at := range definitions(code, name) {
		class := ""
		if m := qualifier.FindStringSubmatch(code[:at]); m != nil {
			class = m[1]
		}
		out = append(out, class)
	}
	return out
}

// definitionLine is the index of the first line of the one definition of the function name at the top level of a source.
func definitionLine(text, name string) (int, error) {
	code := codeOnly(text)
	found := definitions(code, name)
	if len(found) != 1 {
		return 0, fmt.Errorf("the source has %d definitions of %s at its top level, want one", len(found), name)
	}
	lines := strings.Split(code, "\n")
	line := strings.Count(code[:found[0]], "\n")
	// A return type or a calling convention may stand on lines of its own above the name.
	for line > 0 {
		above := strings.TrimSpace(lines[line-1])
		if above == "" || strings.HasSuffix(above, ";") || strings.HasSuffix(above, "{") || strings.HasSuffix(above, "}") {
			break
		}
		line--
	}
	return line, nil
}
