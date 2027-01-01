// Package textlint holds the rules a matching source must obey as text, before anything is compiled: no forced code, no
// number standing for an address of the program, only switches for code, and nothing included from outside the project.
package textlint

import (
	"cmp"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"reddington/internal/tools/headers"
)

// Range is the addresses of the program's code and data: from Low up to, not including, High.
type Range struct{ Low, High uint64 }

// Finding is one place in a text that breaks a rule.
type Finding struct {
	Line int
	What string
}

var rules = []struct {
	rx   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\b(?:_{0,2}asm|__emit__|_{1,2}emit|geninterrupt)\b`), "inline assembly or emitted bytes"},
	{regexp.MustCompile(`##`), "a word put together with ##; write the word itself"},
	{regexp.MustCompile(`\b_(?:E?[ABCD]X|[ABCD][HL]|E?[SD]I|E?[BS]P|[CDES]S|FLAGS)\b`), "a register used by name"},
	{regexp.MustCompile(`#\s*pragma\s+(?:option|inline|codeseg|warn|startup|exit)\b`), "a #pragma that changes the compiler"},
	{regexp.MustCompile(`\(\s*\(\s*[\w\s*]+\(\s*(?:\w+\s+)?\*\s*\)\s*\([^()]*\)\s*\)\s*&?\s*\w+\s*\)\s*\(`), "data or a number called as a function"},
}

var (
	dataByte  = regexp.MustCompile(`(?i)\bdb\b`)
	word      = regexp.MustCompile(`[\w.]+`)
	number    = regexp.MustCompile(`^(0x[0-9a-fA-F]+|\d{7,})[uUlL]*$`)
	octal     = regexp.MustCompile(`^0[0-7]+$`)
	codeFlag  = regexp.MustCompile(`^-(?:[345]|r|r-|rd|k-?|O[12]?|O-?[a-zA-Z]-?|O-|a[1248]?|a-|b-?|d-?|x-?|xd-?|RT-?|K-?|vi-?)$`)
	flagsLine = regexp.MustCompile(`(?m)^//.*?\bflags=((?:\s*[-/]\S+)*)`)
	array     = regexp.MustCompile(`\b(?:char|BYTE|short|int|long|unsigned|WORD|DWORD)\b[^;{}()]*\[[^\]]*\]\s*=\s*\{([^{}]*)\}`)
	quoted    = regexp.MustCompile(`(?s)//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`)
	include   = regexp.MustCompile(`(?m)^[ \t]*#[ \t]*include\b[ \t]*([^\n]*)`)
	plainName = regexp.MustCompile(`^(?:"([^"]+)"|<([^>]+)>)`)
)

// splice joins each line that ends in a backslash with the next, as the compiler does, and keeps the number of lines.
func splice(text string) string {
	var out strings.Builder
	held := 0
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if rest, ok := strings.CutSuffix(l, `\`); ok {
			out.WriteString(rest)
			held++
			continue
		}
		out.WriteString(l)
		out.WriteString(strings.Repeat("\n", held+1))
		held = 0
	}
	s := out.String()
	return s[:max(0, len(s)-1)]
}

// blank removes comments and, unless keepStrings, the inside of strings; line numbers stay.
func blank(text string, keepStrings bool) string {
	return quoted.ReplaceAllStringFunc(text, func(s string) string {
		switch {
		case s[0] == '"' && !keepStrings:
			return `""`
		case s[0] == '\'' && !keepStrings:
			return "''"
		case s[0] == '"' || s[0] == '\'':
			return s
		}
		return strings.Repeat("\n", strings.Count(s, "\n")) + " "
	})
}

// value is the value of a C number: 0x..., octal with a leading zero, or decimal.
func value(s string) (uint64, bool) {
	base, digits := 10, s
	switch {
	case strings.HasPrefix(s, "0x") || strings.HasPrefix(s, "0X"):
		base, digits = 16, s[2:]
	case octal.MatchString(s):
		base = 8
	case len(s) > 1 && s[0] == '0' && strings.Trim(s, "0") != "":
		return 0, false
	}
	v, err := strconv.ParseUint(digits, base, 64)
	if errors.Is(err, strconv.ErrRange) {
		return v, true // too large for any address, and still a number
	}
	return v, err == nil
}

func lintCode(code string, space Range) []Finding {
	var out []Finding
	add := func(at int, what string) {
		out = append(out, Finding{strings.Count(code[:at], "\n") + 1, what})
	}
	match := func(m []int, what string) {
		found := strings.TrimSpace(code[m[0]:m[1]])
		add(m[0], what+": "+found[:min(len(found), 40)])
	}
	for _, r := range rules {
		for _, m := range r.rx.FindAllStringIndex(code, -1) {
			match(m, r.what)
		}
	}
	for _, m := range dataByte.FindAllStringIndex(code, -1) {
		rest := strings.TrimLeft(code[m[1]:], " \t\r\n\v\f")
		if rest == "" || !strings.ContainsRune(";,=)]", rune(rest[0])) {
			match(m, rules[0].what)
		}
	}
	for _, m := range word.FindAllStringIndex(code, -1) {
		n := number.FindStringSubmatch(code[m[0]:m[1]])
		if n == nil {
			continue
		}
		switch v, ok := value(n[1]); {
		case !ok:
			add(m[0], "no number of C: "+n[1])
		case v >= space.Low && v < space.High:
			add(m[0], fmt.Sprintf("a fixed address: %s. Use a name: extern int g_%08x;", n[1], v))
		}
	}
	for _, m := range array.FindAllStringSubmatchIndex(code, -1) {
		var b []byte
		for _, x := range strings.Split(code[m[2]:m[3]], ",") {
			x, negative := strings.CutPrefix(strings.TrimSpace(x), "-")
			v, ok := value(x)
			if !ok {
				continue
			}
			if negative {
				v = -v
			}
			if v32 := uint32(v & 0xffffffff); v32 > 0xffff {
				b = binary.LittleEndian.AppendUint32(b, v32)
			} else {
				b = append(b, byte(v32&0xff))
			}
		}
		if len(b) >= 6 && looksLikeCode(string(b)) {
			add(m[0], "an array that looks like machine code")
		}
	}
	return out
}

func looksLikeCode(b string) bool {
	if strings.HasPrefix(b, "\x55\x8b\xec") || strings.HasPrefix(b, "\x55\x89\xe5") {
		return true
	}
	if strings.IndexByte(b, 0xc3) < 0 {
		return false
	}
	return slices.ContainsFunc([]byte(b), func(c byte) bool { return c == 0x8b || c == 0x89 || c == 0xa1 || c == 0xe8 })
}

// Text returns everything in a source that the rules forbid, read both with and without its lines joined.
func Text(text string, space Range) []Finding { return textWith(text, space, nil) }

// textWith is Text with the switches of the project's compiler; nil allows the Borland code switches.
func textWith(text string, space Range, allowed func(string) bool) []Finding {
	notAllowed := "Allowed are only switches for code, like -3 -r- -O1 -Ov"
	if allowed == nil {
		allowed = codeFlag.MatchString
	} else {
		notAllowed = "The project's compiler does not allow it: only switches that change the code are"
	}
	out := append(lintCode(blank(splice(text), false), space), lintCode(blank(text, false), space)...)
	switches := func(line int, flags string) {
		for _, f := range strings.Fields(flags) {
			if !allowed(f) {
				out = append(out, Finding{line, "the switch " + f + " in flags=. " + notAllowed})
			}
		}
	}
	for _, m := range flagsLine.FindAllStringSubmatchIndex(text, -1) {
		switches(strings.Count(text[:m[0]], "\n")+1, text[m[2]:m[3]])
	}
	for i, line := range strings.Split(text, "\n") {
		if h := headers.Parse(strings.TrimRight(line, "\r")); h != nil {
			switches(i+1, h.Flags)
		}
	}
	slices.SortFunc(out, func(a, b Finding) int { return cmp.Or(a.Line-b.Line, strings.Compare(a.What, b.What)) })
	return slices.Compact(out)
}

// Options say which project to read.
type Options struct {
	// Root is the project's folder; include and config are below it.
	Root      string
	Addresses Range
	// Src, Tables and Config are the program's sources, tables and config folder below Root; empty means "src",
	// "tables" and "config".
	Src, Tables, Config string
	// Switches says whether the project's compiler allows a switch in flags=; nil allows the Borland code switches.
	Switches func(string) bool
}

// Report is what a whole project gave.
type Report struct {
	// Files is how many files of src and include were read.
	Files int
	// Problems are the places that break a rule, each with its file.
	Problems []string
}

type linter struct {
	Options
	seen      map[string]bool
	slots     map[string]uint64 // "class slot" to the function in that slot
	functions map[uint64]map[string]string
}

// Tree reads every file of src and include, every file they include from the project, and config/link_names.txt.
func Tree(o Options) (Report, error) {
	root, err := filepath.Abs(o.Root)
	if err != nil {
		return Report{}, err
	}
	o.Root = root
	o.Src, o.Tables, o.Config = cmp.Or(o.Src, "src"), cmp.Or(o.Tables, "tables"), cmp.Or(o.Config, "config")
	l := &linter{Options: o, seen: map[string]bool{}}
	if err := l.tables(); err != nil {
		return Report{}, err
	}
	var report Report
	for _, dir := range []string{o.Src, "include"} {
		err := filepath.WalkDir(filepath.Join(o.Root, dir), func(path string, d fs.DirEntry, err error) error {
			if errors.Is(err, fs.ErrNotExist) {
				return nil
			}
			if err != nil || d.IsDir() || strings.HasPrefix(d.Name(), ".") {
				return err
			}
			found, err := l.file(path, filepath.Dir(path))
			if err != nil {
				return err
			}
			report.Problems = append(report.Problems, found...)
			report.Files++
			return nil
		})
		if err != nil {
			return Report{}, err
		}
	}
	names, err := l.linkNames()
	if err != nil {
		return Report{}, err
	}
	report.Problems = append(report.Problems, names...)
	return report, nil
}

// File checks one source and every file it includes from the project, and returns the first place that breaks a rule, or
// "". path is relative to the project's folder.
func File(o Options, path string) (string, error) {
	root, err := filepath.Abs(o.Root)
	if err != nil {
		return "", err
	}
	o.Root = root
	o.Src, o.Tables, o.Config = cmp.Or(o.Src, "src"), cmp.Or(o.Tables, "tables"), cmp.Or(o.Config, "config")
	l := &linter{Options: o, seen: map[string]bool{}}
	if err := l.tables(); err != nil {
		return "", err
	}
	full := filepath.Join(root, filepath.FromSlash(path))
	found, err := l.file(full, filepath.Dir(full))
	if err != nil || len(found) == 0 {
		return "", err
	}
	return found[0], nil
}

func (l *linter) rel(path string) string {
	if r, err := filepath.Rel(l.Root, path); err == nil && filepath.IsLocal(r) {
		return filepath.ToSlash(r)
	}
	return path
}

// outside reports whether a file, followed through its links, stands outside the project's folder.
func (l *linter) outside(path string) bool {
	root, err := filepath.EvalSymlinks(l.Root)
	if err != nil {
		return true
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil {
		return true
	}
	r, err := filepath.Rel(root, real)
	return err != nil || !filepath.IsLocal(r)
}

// inside is folder/name when that is a file, whatever the case of the letters: Windows and Wine do not look at the case.
func inside(folder, name string) (string, bool) {
	p := folder
	for _, part := range strings.Split(name, "/") {
		q := filepath.Join(p, part)
		if _, err := os.Stat(q); err != nil {
			entries, err := os.ReadDir(p)
			if err == nil {
				for _, e := range entries {
					if strings.EqualFold(e.Name(), part) {
						q = filepath.Join(p, e.Name())
						break
					}
				}
			}
		}
		p = q
	}
	info, err := os.Stat(p)
	return p, err == nil && info.Mode().IsRegular()
}

// file checks one file and every file it includes from here. base is the folder of the source that began the chain. The
// file's own places come first, then those of the files it includes.
func (l *linter) file(path, base string) ([]string, error) {
	if l.seen[path] {
		return nil, nil
	}
	l.seen[path] = true
	raw, err := os.ReadFile(path) //nolint:gosec // G304: the project's own sources
	if err != nil {
		return nil, err
	}
	text := string(raw)
	findings := textWith(text, l.Addresses, l.Switches)
	if strings.HasPrefix(path, filepath.Join(l.Root, "include")+string(filepath.Separator)) {
		findings = append(findings, l.slotFaults(text)...)
	}
	var included []string
	joinedTexts := []string{splice(text)}
	if joinedTexts[0] != text {
		joinedTexts = append(joinedTexts, text)
	}
	for _, joined := range joinedTexts {
		code := blank(joined, true)
		for _, m := range include.FindAllStringSubmatchIndex(code, -1) {
			line := strings.Count(code[:m[0]], "\n") + 1
			n := plainName.FindStringSubmatch(code[m[2]:m[3]])
			if n == nil {
				findings = append(findings, Finding{line, "an #include without a plain file name"})
				continue
			}
			name := strings.ReplaceAll(strings.TrimSpace(n[1]+n[2]), `\`, "/")
			var found []string
			for _, dir := range []string{filepath.Dir(path), base, filepath.Join(l.Root, "include")} {
				if p, ok := inside(dir, name); ok && !slices.Contains(found, p) {
					found = append(found, p)
				}
			}
			if strings.Contains(name, ":") || strings.HasPrefix(name, "/") || (len(found) == 0 && strings.Contains(name, "..")) ||
				slices.ContainsFunc(found, l.outside) {
				findings = append(findings, Finding{line, "an #include from outside: " + name + ". Put the header in include/"})
				continue
			}
			included = append(included, found...)
		}
	}
	slices.SortFunc(findings, func(a, b Finding) int { return cmp.Or(a.Line-b.Line, strings.Compare(a.What, b.What)) })
	var out []string
	for _, f := range slices.Compact(findings) {
		out = append(out, fmt.Sprintf("%s line %d: %s", l.rel(path), f.Line, f.What))
	}
	slices.Sort(included)
	for _, p := range slices.Compact(included) {
		more, err := l.file(p, base)
		if err != nil {
			return nil, err
		}
		out = append(out, more...)
	}
	return out, nil
}

// table reads tables/NAME as rows by column name; nil when the project has no such table.
func (l *linter) table(name string) ([]map[string]string, error) {
	f, err := os.Open(filepath.Join(l.Root, l.Tables, name)) //nolint:gosec // G304: the project's own table
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	r := csv.NewReader(f)
	r.FieldsPerRecord = -1
	all, err := r.ReadAll()
	if err != nil {
		return nil, fmt.Errorf("tables/%s: %w", name, err)
	}
	var rows []map[string]string
	for i := 1; i < len(all); i++ {
		row := map[string]string{}
		for j, column := range all[0] {
			if j < len(all[i]) {
				row[column] = all[i][j]
			}
		}
		rows = append(rows, row)
	}
	return rows, nil
}

func address(s string) uint64 {
	v, _ := strconv.ParseUint(strings.TrimPrefix(s, "0x"), 16, 64)
	return v
}

func (l *linter) tables() error {
	vtables, err := l.table("vtables.csv")
	if err != nil {
		return err
	}
	l.slots = map[string]uint64{}
	for _, r := range vtables {
		if r["part"] == "0" || r["part"] == "" {
			l.slots[r["class"]+" "+r["slot"]] = address(r["function"])
		}
	}
	functions, err := l.table("functions.csv")
	if err != nil {
		return err
	}
	l.functions = map[uint64]map[string]string{}
	for _, r := range functions {
		l.functions[address(r["address"])] = r
	}
	return nil
}

var (
	declared     = regexp.MustCompile(`^\s*([^/\s][^/]*?|)\s*//\s*(?:(\d+)\s+)?0x([0-9a-fA-F]{8})\b`)
	functionName = regexp.MustCompile(`((?:\w+\s*::\s*)*(?:~\s*\w+|operator\s*[^\s(]+|\w+))\s*\(`)
	classLine    = regexp.MustCompile(`^(?:class|struct)\s+(\w+)[^;]*$`)
)

// slotFaults checks "slot 0xADDRESS" behind each virtual function of a header against the class's table in the program:
//
//	char State();   // 10 0x0041db24
func (l *linter) slotFaults(text string) []Finding {
	var out []Finding
	class := ""
	for i, line := range strings.Split(strings.ReplaceAll(text, "\r", ""), "\n") {
		if m := classLine.FindStringSubmatch(line); m != nil {
			class = m[1]
		} else if strings.HasPrefix(line, "}") {
			class = ""
		}
		m := declared.FindStringSubmatch(line)
		if m == nil || m[2] == "" {
			continue
		}
		owner := class
		if f := functionName.FindStringSubmatch(m[1]); f != nil {
			name := strings.Join(strings.Fields(f[1]), "")
			if class != "" {
				name = class + "::" + name
			}
			owner, _, _ = strings.Cut(name, "::")
		}
		slot, err := strconv.Atoi(m[2])
		if err != nil {
			continue
		}
		at := address(m[3])
		if want, ok := l.slots[owner+" "+strconv.Itoa(slot)]; ok && want != at {
			out = append(out, Finding{i + 1, fmt.Sprintf("slot %d of %s is 0x%08x, not 0x%08x (tables/vtables.csv)",
				slot, owner, want, at)})
		}
	}
	return out
}

var (
	linkAddress = regexp.MustCompile(`^0x[0-9a-fA-F]{8}$`)
	destructor  = regexp.MustCompile(`^@(\w+)@\$bdtr\$`)
)

// linkNames checks config/link_names.txt: each name once, each address once, each address known.
func (l *linter) linkNames() ([]string, error) {
	raw, err := os.ReadFile(filepath.Join(l.Root, filepath.FromSlash(l.Config), "link_names.txt"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	globals, err := l.table("globals.csv")
	if err != nil {
		return nil, err
	}
	known := map[uint64]bool{}
	for _, r := range globals {
		known[address(r["address"])] = true
	}
	var out []string
	names, taken := map[string]bool{}, map[uint64]string{}
	for i, line := range headers.Lines(string(raw)) {
		line, _, _ = strings.Cut(line, "#")
		s := strings.Fields(line)
		if len(s) == 0 {
			continue
		}
		add := func(format string, args ...any) {
			out = append(out, fmt.Sprintf("%s/link_names.txt line %d", l.Config, i+1)+fmt.Sprintf(format, args...))
		}
		if len(s) != 2 || !linkAddress.MatchString(s[0]) {
			add(" must be: 0xADDRESS name")
			continue
		}
		at, name := address(s[0]), s[1]
		if names[name] {
			add(": %s is there twice", name)
		}
		if other, ok := taken[at]; ok {
			add(": 0x%08x already has the name %s. One thing has one name: use that one in the source", at, other)
		}
		f, isFunction := l.functions[at]
		if !known[at] && !isFunction {
			add(": 0x%08x is neither a function nor a variable in tables/", at)
		}
		if isFunction && strings.Contains(f["detail"], "destructor, inline or made by the compiler") {
			add(": 0x%08x: the compiler makes that destructor itself. Remove the destructor from the header of the class, "+
				"write no function for it and no line in config/link_names.txt", at)
		}
		if m := destructor.FindStringSubmatch(name); m != nil && isFunction && f["name_from"] == "type record" && f["class"] != m[1] {
			add(": the destructor at 0x%08x is that of %s", at, f["class"])
		}
		names[name], taken[at] = true, name
	}
	return out, nil
}
