// Package scaffold writes a new x86 decompilation repository for a target the Reddington gate can judge.
//
// The files come in two layers. templates/common holds what every project has: the working rules, the status page, the
// progress site and its tools, the function list the gate reads and the Ghidra function starts progress is counted against.
// templates/<family> holds what one compiler family adds or replaces, chosen by the Family of the target's compiler profile,
// so a new Borland or Microsoft profile gets its family's files with no change here. A file in the family layer replaces the
// common file of the same path.
package scaffold

import (
	"bufio"
	"bytes"
	"debug/pe"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/family"
)

//go:embed all:templates
var templates embed.FS

// placeholder marks a value to fill in a template, for example @@TITLE@@.
var placeholder = regexp.MustCompile(`@@[A-Z_0-9]+@@`)

var (
	idPattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]*$`)
	prefixPattern = regexp.MustCompile(`^[a-z][a-z0-9]*$`)
	// windowsPath catches switches a Windows shell turned into paths: Git Bash passes /O1 to a native program as
	// C:/Program Files/Git/O1 unless MSYS_NO_PATHCONV=1 is set.
	windowsPath = regexp.MustCompile(`(^|\s)[A-Za-z]:[/\\]`)
)

// DefaultFlags are the switches a new project of a family starts from when none are given. They are a starting point: the
// header line of each function records the switches it matched with.
var DefaultFlags = map[string]string{
	"borland": "-3",
	"msvc":    "/O2",
	// msc386 is not measured: /G3 /Ox is the example of the family's own test, a place to start from.
	"msc386": "/G3 /Ox",
	// masm386 is an assembler: /Ml keeps the case of names, and is the one switch its family accepts.
	"masm386": "/Ml",
}

// DefaultSets are the switch sets the flags generator tries after the ones a project's matched functions use, so a function
// whose switches the project has not used yet can still be found. The first is the family's DefaultFlags. Borland's are the
// six measured on Widget Workshop; the Visual C++ ones are cl's optimisation switches and are not measured.
var DefaultSets = map[string][]string{
	"borland": {"-3", "-3 -r-", "-3 -O1", "-3 -O1 -r-", "-3 -O2", "-3 -O2 -r-"},
	"msvc":    {"/O2", "/O1", "/Ox", "/Od", "/O2 /Oy-", "/O1 /Oy-"},
	"msc386":  {"/G3 /Ox", "/G3 /O1", "/G3 /O2", "/G3 /Od"},
	"masm386": {"/Ml"},
}

// Options describe the project to write.
type Options struct {
	ID        string // repository name, for example "simant-decomp"
	Title     string // the game's name, for example "SimAnt"
	Publisher string // for example "Maxis"
	Build     string // which build of the program, for example "Win95 build"
	Rights    string // who holds the rights, for the disclaimer; the publisher when empty
	Owner     string // the account that hosts the repository, for links
	Prefix    string // source file prefix: src/<prefix>_<address>.cpp
	Flags     string // compiler switches; the family's DefaultFlags when empty
	Profile   family.Profile
	Target    Target
	// Ghidra are the function starts Ghidra found in the target (scripts/ghidra/export-functions.sh writes them). Required:
	// progress is counted against them.
	Ghidra []uint32
	// RuntimeLabel, ExtraChecks and Basis are values a project records after it is scaffolded (see record): what the page
	// calls the compiler's run-time library, the commands its check workflow adds, and who found each figure.
	RuntimeLabel string
	ExtraChecks  []string
	Basis        map[string]string
}

// Target is what the scaffold reads from the target executable. The executable itself is never copied.
type Target struct {
	Name      string // file name, for example "SIMANT.EXE"
	SHA256    string
	Size      int64
	CodeStart uint32 // virtual address of the start of the code section that holds the entry point
	CodeEnd   uint32 // and of its end, rounded up to the section alignment
}

// Result says what was written.
type Result struct {
	Files     []string // paths relative to the output folder, sorted
	Overlay   bool     // whether the compiler family had files of its own
	CodeBytes uint32   // the most bytes progress can count: from the first Ghidra function to the end of the code section
}

// ReadTarget reads the name, hash, size and code range of a PE executable.
func ReadTarget(file string, sha256 string) (Target, error) {
	info, err := os.Stat(file)
	if err != nil {
		return Target{}, err
	}
	f, err := pe.Open(file)
	if err != nil {
		return Target{}, fmt.Errorf("%s is not a PE executable: %w", file, err)
	}
	defer func() { _ = f.Close() }()
	oh, ok := f.OptionalHeader.(*pe.OptionalHeader32)
	if !ok {
		return Target{}, fmt.Errorf("%s is not a 32-bit PE executable", file)
	}
	for _, s := range f.Sections {
		if s.VirtualAddress <= oh.AddressOfEntryPoint && oh.AddressOfEntryPoint < s.VirtualAddress+s.VirtualSize {
			align := oh.SectionAlignment
			if align == 0 {
				align = 1
			}
			end := s.VirtualAddress + (s.VirtualSize+align-1)/align*align
			return Target{Name: filepath.Base(file), SHA256: sha256, Size: info.Size(),
				CodeStart: oh.ImageBase + s.VirtualAddress, CodeEnd: oh.ImageBase + end}, nil
		}
	}
	return Target{}, fmt.Errorf("%s: no section holds the entry point 0x%x", file, oh.AddressOfEntryPoint)
}

// ParseGhidra reads a function start list: one hexadecimal address per line, with # comments and blank lines skipped.
func ParseGhidra(data []byte) ([]uint32, error) {
	var out []uint32
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(line), "0x"), 16, 32)
		if err != nil {
			return nil, fmt.Errorf("line %d: %q is not an address", n, line)
		}
		out = append(out, uint32(v))
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func (o *Options) check() error {
	var bad []string
	for name, v := range map[string]string{"id": o.ID, "title": o.Title, "publisher": o.Publisher, "owner": o.Owner,
		"build": o.Build} {
		if strings.TrimSpace(v) == "" {
			bad = append(bad, name+" is empty")
		}
	}
	if !idPattern.MatchString(o.ID) {
		bad = append(bad, fmt.Sprintf("id %q: use lower-case letters, digits and hyphens", o.ID))
	}
	if !prefixPattern.MatchString(o.Prefix) {
		bad = append(bad, fmt.Sprintf("prefix %q: use lower-case letters and digits, starting with a letter", o.Prefix))
	}
	if windowsPath.MatchString(o.Flags) {
		bad = append(bad, fmt.Sprintf("flags %q look like a path: the shell converted a switch (in Git Bash set "+
			"MSYS_NO_PATHCONV=1)", o.Flags))
	}
	if !o.Profile.Runnable {
		bad = append(bad, fmt.Sprintf("compiler %q is not runnable in the gate: %s", o.Profile.ID, o.Profile.Note))
	}
	if !o.Profile.PE() {
		bad = append(bad, fmt.Sprintf("compiler %q builds %s programs; the scaffold reads PE targets only", o.Profile.ID,
			o.Profile.Target))
	}
	if o.Target.Name == "" || o.Target.CodeEnd <= o.Target.CodeStart {
		bad = append(bad, "the target's code section is unknown")
	}
	if len(o.Ghidra) == 0 {
		bad = append(bad, "no Ghidra function starts: run scripts/ghidra/export-functions.sh on the target first")
	}
	for _, v := range []string{o.ID, o.Title, o.Publisher, o.Build, o.Rights, o.Owner, o.Flags} {
		if strings.Contains(v, "@@") {
			bad = append(bad, fmt.Sprintf("%q holds @@, which marks a template value", v))
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		return errors.New(strings.Join(bad, "; "))
	}
	return nil
}

// codeBytes is the figure tools/progress.py computes before the library is separated: from the first function start below
// the end of the code section to that end.
func (o *Options) codeBytes() uint32 {
	for _, a := range o.Ghidra {
		if a >= o.Target.CodeStart && a < o.Target.CodeEnd {
			return o.Target.CodeEnd - a
		}
	}
	return 0
}

// Write fills the templates into dir, which must not exist or be empty.
func Write(dir string, o Options) (Result, error) {
	if o.Flags == "" {
		o.Flags = DefaultFlags[o.Profile.Family]
	}
	if o.Rights == "" {
		o.Rights = o.Publisher
	}
	if err := o.check(); err != nil {
		return Result{}, err
	}
	if err := recordOf(o).validate(); err != nil {
		return Result{}, err
	}
	if entries, err := os.ReadDir(dir); err == nil && len(entries) > 0 {
		return Result{}, fmt.Errorf("%s is not empty", dir)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return Result{}, err
	}

	files := map[string][]byte{}
	if err := collect("templates/common", files); err != nil {
		return Result{}, err
	}
	overlay := "templates/" + o.Profile.Family
	_, statErr := fs.Stat(templates, overlay)
	hasOverlay := statErr == nil
	if hasOverlay {
		if err := collect(overlay, files); err != nil {
			return Result{}, err
		}
	}

	res := Result{Overlay: hasOverlay, CodeBytes: o.codeBytes()}
	out, err := fill(files, values(o, res.CodeBytes))
	if err != nil {
		return Result{}, err
	}
	record, err := recordOf(o).marshal()
	if err != nil {
		return Result{}, err
	}
	out[RecordFile] = record

	var list strings.Builder
	fmt.Fprintf(&list, "# Function starts of %s from a Ghidra headless analysis, one per line.\n", o.Target.Name)
	for _, a := range o.Ghidra {
		fmt.Fprintf(&list, "0x%08x\n", a)
	}
	out["ghidra_functions.txt"] = []byte(list.String())
	out["src/.gitkeep"] = nil

	for name, body := range out {
		p := filepath.Join(dir, filepath.FromSlash(name))
		// The repository is meant to be shared and committed: its folders and files are readable by everyone.
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: see above
			return Result{}, err
		}
		if err := os.WriteFile(p, body, 0o644); err != nil { //nolint:gosec // G306: see above
			return Result{}, err
		}
		res.Files = append(res.Files, name)
	}
	sort.Strings(res.Files)
	return res, nil
}

// values are the template values of a project.
func values(o Options, codeBytes uint32) *strings.Replacer {
	size := uint64(o.Target.Size) //nolint:gosec // G115: a file size, never negative
	return strings.NewReplacer(
		"@@ID@@", o.ID, "@@TITLE@@", o.Title, "@@PUBLISHER@@", o.Publisher, "@@BUILD@@", o.Build,
		"@@RIGHTS@@", o.Rights, "@@OWNER@@", o.Owner, "@@PREFIX@@", o.Prefix, "@@FLAGS@@", o.Flags,
		"@@COMPILER@@", o.Profile.ID, "@@PRODUCT@@", o.Profile.Product, "@@EXE@@", o.Target.Name,
		"@@SHA256@@", o.Target.SHA256, "@@SIZE@@", thousands(size),
		"@@CODE_END@@", fmt.Sprintf("0x%X", o.Target.CodeEnd), "@@CODE_BYTES@@", thousands(uint64(codeBytes)),
		"@@GHIDRA_COUNT@@", strconv.Itoa(len(o.Ghidra)), "@@EXTRA_CHECKS@@", extraChecks(o.ExtraChecks),
	)
}

// extraChecks writes a project's own commands as the steps of its check workflow, each a line that ends the step.
func extraChecks(commands []string) string {
	var b strings.Builder
	for _, c := range commands {
		// Always a single-quoted scalar: no command can then be read as anything but text, whatever it ends or starts with.
		b.WriteString("      - run: '" + strings.ReplaceAll(c, "'", "''") + "'\n")
	}
	return b.String()
}

// fill puts the values into each template; a value left unfilled is an error.
func fill(files map[string][]byte, v *strings.Replacer) (map[string][]byte, error) {
	out := map[string][]byte{}
	for name, body := range files {
		filled := v.Replace(string(body))
		if left := placeholder.FindString(filled); left != "" {
			return nil, fmt.Errorf("template %s: no value for %s", name, left)
		}
		if name == "gitignore" { // kept without the dot so the template folder's own git does not read it
			name = ".gitignore"
		}
		out[name] = []byte(filled)
	}
	return out, nil
}

// collect adds every file under root to files, keyed by its path below root.
func collect(root string, files map[string][]byte) error {
	return fs.WalkDir(templates, root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		body, err := templates.ReadFile(p)
		if err != nil {
			return err
		}
		rel := strings.TrimPrefix(p, root+"/")
		files[path.Clean(rel)] = body
		return nil
	})
}

// Families lists the compiler families that have files of their own.
func Families() []string {
	entries, _ := templates.ReadDir("templates")
	var out []string
	for _, e := range entries {
		if e.IsDir() && e.Name() != "common" {
			out = append(out, e.Name())
		}
	}
	return out
}

// thousands writes n with commas, as tools/progress.py does.
func thousands(n uint64) string {
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
