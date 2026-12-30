package scaffold

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/layout"
)

// RecordFile holds the values the scaffold filled in, so that the template's own files can be written again later.
const RecordFile = ".reddington/scaffold.toml"

// Owned are the files the template owns in every project: the same in each, apart from the recorded values. Refresh
// writes them again; every other file belongs to the project once it is scaffolded.
var Owned = []string{
	".claude/skills/reddington/SKILL.md",
	".githooks/commit-msg",
	".githooks/pre-commit",
	".githooks/pre-push",
	".githooks/private-guard.sh",
	".github/workflows/check.yml",
	".github/workflows/pages.yml",
	"site/index.html",
	"site/main.js",
	"site/style.css",
}

// recordHeader opens the record, so whoever reads it knows what it is for.
const recordHeader = `# The values reddington-x86gate scaffold filled into the template. "reddington-x86gate scaffold --refresh" writes the
# template's own files (site/, the workflows and the others) again from them; to change one of those files for this
# project, change a value here and refresh. Every other file belongs to the project.
`

// record is the TOML form of the values.
type record struct {
	ID        string `toml:"id"`
	Title     string `toml:"title"`
	Publisher string `toml:"publisher"`
	Build     string `toml:"build"`
	Rights    string `toml:"rights"`
	Owner     string `toml:"owner"`
	Prefix    string `toml:"prefix"`
	Flags     string `toml:"flags"`
	Compiler  string `toml:"compiler"`
	Exe       string `toml:"exe"`
	CodeEnd   string `toml:"code_end"`
	// SHA256 are the hashes of the game's files, the target's first, which "reddington tools public-check" refuses to
	// see committed. A project with more than one game file lists each.
	SHA256 []string `toml:"sha256"`
	// RuntimeLabel is how the page names the compiler's run-time library; the generic label when empty.
	RuntimeLabel string `toml:"runtime_label,omitempty"`
	// ExtraChecks are commands the project's own check workflow runs after the template's, one step each.
	ExtraChecks []string `toml:"extra_checks,omitempty"`
	// Basis says who found each figure of the page: "reproduced" when the maintainer repeated it, else
	// "contributor-claimed". The keys are main, program, made, mfc, runtime and imports. A table, so it comes last.
	Basis map[string]string `toml:"basis,omitempty"`
}

// basisKeys are the figures a record can say the basis of.
var basisKeys = []string{"main", "program", "made", "mfc", "runtime", "imports"}

func recordOf(o Options) record {
	return record{ID: o.ID, Title: o.Title, Publisher: o.Publisher, Build: o.Build, Rights: o.Rights, Owner: o.Owner,
		Prefix: o.Prefix, Flags: o.Flags, Compiler: o.Profile.ID, Exe: o.Target.Name,
		CodeEnd: fmt.Sprintf("0x%X", o.Target.CodeEnd), SHA256: []string{o.Target.SHA256},
		RuntimeLabel: o.RuntimeLabel, ExtraChecks: o.ExtraChecks, Basis: o.Basis}
}

// validate refuses a recorded value that would break an owned file.
func (r record) validate() error {
	var bad []string
	for _, v := range append([]string{r.RuntimeLabel}, r.ExtraChecks...) {
		if strings.ContainsAny(v, "\r\n") || strings.Contains(v, "@@") {
			bad = append(bad, fmt.Sprintf("%q holds a line break or @@", v))
		}
	}
	for _, c := range r.ExtraChecks {
		if strings.TrimSpace(c) == "" {
			bad = append(bad, "an extra check is empty")
		}
	}
	for k, v := range r.Basis {
		if !slices.Contains(basisKeys, k) {
			bad = append(bad, fmt.Sprintf("basis %q: use one of %s", k, strings.Join(basisKeys, ", ")))
		}
		if v != "reproduced" && v != "contributor-claimed" {
			bad = append(bad, fmt.Sprintf("basis %s = %q: use reproduced or contributor-claimed", k, v))
		}
	}
	sort.Strings(bad)
	if len(bad) > 0 {
		return fmt.Errorf("scaffold: %s: %s", RecordFile, strings.Join(bad, "; "))
	}
	return nil
}

func (r record) marshal() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(recordHeader + "\n")
	if err := toml.NewEncoder(&buf).Encode(r); err != nil {
		return nil, fmt.Errorf("scaffold: write %s: %w", RecordFile, err)
	}
	return buf.Bytes(), nil
}

// options turns the record back into what the owned files need.
func (r record) options() (Options, error) {
	p, ok := family.Lookup(r.Compiler)
	if !ok {
		return Options{}, fmt.Errorf("scaffold: %s: no compiler profile %q", RecordFile, r.Compiler)
	}
	end, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(r.CodeEnd), "0x"), 16, 32)
	if err != nil {
		return Options{}, fmt.Errorf("scaffold: %s: code_end %q is not an address", RecordFile, r.CodeEnd)
	}
	if err := r.validate(); err != nil {
		return Options{}, err
	}
	return Options{ID: r.ID, Title: r.Title, Publisher: r.Publisher, Build: r.Build, Rights: r.Rights, Owner: r.Owner,
		Prefix: r.Prefix, Flags: r.Flags, Profile: p, Target: Target{Name: r.Exe, CodeEnd: uint32(end)},
		RuntimeLabel: r.RuntimeLabel, ExtraChecks: r.ExtraChecks, Basis: r.Basis}, nil
}

// recordedOptions reads the record of the project in dir and turns it back into the options its owned files need.
func recordedOptions(dir string) (Options, error) {
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(RecordFile))) //nolint:gosec // G304: the project to refresh
	if errors.Is(err, fs.ErrNotExist) {
		return Options{}, fmt.Errorf("scaffold: %s is missing; write it with the values the project was scaffolded with",
			RecordFile)
	} else if err != nil {
		return Options{}, err
	}
	var r record
	if err := toml.Unmarshal(raw, &r); err != nil {
		return Options{}, fmt.Errorf("scaffold: read %s: %w", RecordFile, err)
	}
	var old struct {
		Program []oldProgram `toml:"program"`
	}
	if err := toml.Unmarshal(raw, &old); err != nil {
		return Options{}, fmt.Errorf("scaffold: read %s: %w", RecordFile, err)
	}
	for _, p := range old.Program {
		if msg := programPrefixProblem(p.Prefix); msg != "" {
			return Options{}, fmt.Errorf("scaffold: %s: program %q: %s", RecordFile, p.Exe, msg)
		}
	}
	// With versions, the owned files take what they need of one program from the first.
	var v layout.Record
	if err := toml.Unmarshal(raw, &v); err != nil {
		return Options{}, fmt.Errorf("scaffold: read %s: %w", RecordFile, err)
	}
	if len(v.Versions) > 0 {
		if err := v.Validate(); err != nil {
			return Options{}, fmt.Errorf("scaffold: %w", err)
		}
		f := v.Versions[0].Files[0]
		r.Prefix, r.Flags, r.Compiler, r.Exe, r.CodeEnd = f.Prefix, f.Flags, f.Compiler, f.Exe, f.CodeEnd
	}
	o, err := r.options()
	o.oldPrograms = old.Program
	return o, err
}

// Refresh writes the template's own files of the project in dir again from its recorded values, and returns those that
// change, with the retired scripts it removes. With check it writes nothing: a project is current when the list is
// empty.
func Refresh(dir string, check bool) ([]string, error) {
	names, out, err := ownedContent(dir)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, name := range names {
		p := filepath.Join(dir, filepath.FromSlash(name))
		current, err := os.ReadFile(p) //nolint:gosec // G304: a file of the project being refreshed
		if err == nil && bytes.Equal(current, out[name]) {
			continue
		}
		changed = append(changed, name)
		if check {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil { //nolint:gosec // G301: a shared repository
			return nil, err
		}
		if err := os.WriteFile(p, out[name], 0o644); err != nil { //nolint:gosec // G306: a shared repository
			return nil, err
		}
	}
	o, err := recordedOptions(dir)
	if err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = root.Close() }()
	raw, err := root.ReadFile(WrittenFile)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("scaffold: read %s: %w", WrittenFile, err)
	}
	recorded := parseWritten(raw)
	unchanged, _, err := findRetired(root, o, recorded)
	if err != nil {
		return nil, err
	}
	remove, _, err := stillNamed(root, unchanged, out)
	if err != nil {
		return nil, err
	}
	changed = append(changed, remove...)
	if !check {
		if err := removeRetired(root, remove, recorded); err != nil {
			return nil, err
		}
		hashes := map[string]string{}
		for _, name := range names {
			hashes[name] = contentHash(out[name])
		}
		// A retired script that stays keeps its line, so that a later refresh can still tell whether it is a person's.
		for _, name := range retiredNames(o) {
			if sum, ok := recorded[name]; ok {
				hashes[name] = sum
			}
		}
		if err := root.WriteFile(WrittenFile, marshalWritten(hashes), 0o644); err != nil {
			return nil, fmt.Errorf("scaffold: write %s: %w", WrittenFile, err)
		}
	}
	sort.Strings(changed)
	return changed, nil
}

// ownedContent is each owned file's name and what the template makes of it for the project in dir.
func ownedContent(dir string) ([]string, map[string][]byte, error) {
	o, err := recordedOptions(dir)
	if err != nil {
		return nil, nil, err
	}
	files := map[string][]byte{}
	for _, name := range Owned {
		body, err := templates.ReadFile("templates/common/" + name)
		if err != nil {
			return nil, nil, fmt.Errorf("scaffold: template %s: %w", name, err)
		}
		files[name] = body
	}
	out, err := fill(files, values(o, 0))
	if err != nil {
		return nil, nil, err
	}
	return append([]string{}, Owned...), out, nil
}
