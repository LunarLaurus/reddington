package scaffold

// versions.go writes the folders of versions: for a new repository that is given a version or a second program, and for
// a version or a program added to one later.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/adapters/x86/survey"
	"reddington/internal/layout"
)

// Addition is a version, or programs of a version, to add to a repository that has versions.
type Addition struct {
	Version      string // the version's folder and page name; one that exists gets the programs
	VersionTitle string // its title on the page when it is new; the name when empty
	Programs     []Program
}

// versioned moves what Write made for a new repository into the folders of one version.
func versioned(o Options, out map[string][]byte) error {
	name := o.Version
	if name == "" {
		name = baseVersion
	}
	title := o.VersionTitle
	if title == "" {
		title = o.Build
	}
	first := Program{Title: path.Base(o.Target.Name), Prefix: o.Prefix, Flags: o.Flags, Profile: o.Profile, Target: o.Target,
		Ghidra: o.Ghidra}
	r := layout.Record{ID: o.ID, Title: o.Title, Publisher: o.Publisher, Build: o.Build, Rights: o.Rights, Owner: o.Owner,
		RuntimeLabel: o.RuntimeLabel, ExtraChecks: o.ExtraChecks, Basis: o.Basis,
		Versions: []layout.Version{{Name: name, Title: title}}}
	modules := survey.File{Target: o.Target.Name}
	for _, p := range append([]Program{first}, o.Programs...) {
		r.SHA256 = append(r.SHA256, p.Target.SHA256)
		r.Versions[0].Files = append(r.Versions[0].Files, recordFile(p))
		modules.Modules = append(modules.Modules, moduleEntry(name, p))
	}
	if err := r.Validate(); err != nil {
		return err
	}
	empty := out[".reddington/functions.toml"]
	for _, at := range []string{".reddington/functions.toml", "ghidra_functions.txt", "src/.gitkeep"} {
		delete(out, at)
	}
	for _, p := range append([]Program{first}, o.Programs...) {
		for at, body := range programFiles(name, p, empty) {
			out[at] = body
		}
	}
	body, err := modules.Marshal()
	if err != nil {
		return err
	}
	out[path.Join("targets", name, "modules.toml")] = body
	if out[RecordFile], err = marshalVersions(r); err != nil {
		return err
	}
	// The files that are the project's from now on name the places of the first program.
	dir := path.Join("targets", name, o.Prefix)
	paths := strings.NewReplacer("src/"+o.Prefix+"_", dir+"/src/"+o.Prefix+"_", "`src/`", "`"+dir+"/src/`",
		".reddington/functions.toml", dir+"/functions.toml", "`ghidra_functions.txt`", "`"+dir+"/ghidra_functions.txt`",
		"orig/"+o.Target.Name, "orig/"+name+"/"+o.Target.Name)
	for _, doc := range []string{"AGENTS.md", "README.md", "orig/README.md"} {
		out[doc] = []byte(paths.Replace(string(out[doc])))
	}
	return nil
}

func recordFile(p Program) layout.File {
	return layout.File{Prefix: p.Prefix, Title: p.Title, Exe: p.Target.Name, Compiler: p.Profile.ID, Flags: p.Flags,
		CodeEnd: fmt.Sprintf("0x%X", p.Target.CodeEnd), SHA256: p.Target.SHA256}
}

func moduleEntry(version string, p Program) survey.Entry {
	dir := path.Join("targets", version, p.Prefix)
	return survey.Entry{File: p.Target.Name, Format: "pe", Kind: survey.KindBinary, Confirmed: true, Why: "given to the scaffold",
		Description: p.Title, CodeBytes: int(p.Target.CodeEnd - p.Target.CodeStart), Uses: []string{}, Notices: []string{},
		Compiler: p.Profile.ID, Tables: dir + "/tables", Sources: dir + "/src/**/*.cpp"}
}

// programFiles are the files a program's folder starts with: an empty source folder, its function starts and an empty
// list.
func programFiles(version string, p Program, emptyList []byte) map[string][]byte {
	dir := path.Join("targets", version, p.Prefix)
	var starts strings.Builder
	fmt.Fprintf(&starts, "# Function starts of %s from a Ghidra headless analysis, one per line.\n", p.Target.Name)
	for _, a := range p.Ghidra {
		fmt.Fprintf(&starts, "0x%08x\n", a)
	}
	return map[string][]byte{dir + "/src/.gitkeep": nil, dir + "/ghidra_functions.txt": []byte(starts.String()),
		dir + "/functions.toml": emptyList}
}

func marshalVersions(r layout.Record) ([]byte, error) {
	body, err := toml.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("scaffold: write %s: %w", RecordFile, err)
	}
	return append([]byte(recordHeader+"\n"), body...), nil
}

// Add adds programs to a version of the repository at dir, a new version or one it has, and returns the folders it made.
// Each program gets a folder, an entry in the version's module file and a place in the record. A program whose bytes the
// repository already records is refused: one that two versions ship lives in shared/, which a person sets up.
func Add(dir string, a Addition) ([]string, error) {
	r, _, err := layout.Load(dir)
	if err != nil {
		return nil, err
	}
	if len(r.Versions) == 0 {
		return nil, fmt.Errorf("scaffold: %s has no [[version]]: move the repository into the version folders first", RecordFile)
	}
	if len(a.Programs) == 0 {
		return nil, errors.New("scaffold: no program to add")
	}
	if msg := layout.NameProblem(a.Version); msg != "" {
		return nil, fmt.Errorf("scaffold: version %s", msg)
	}
	programs := slices.Clone(a.Programs)
	for i := range programs {
		if programs[i].Flags == "" {
			programs[i].Flags = DefaultFlags[programs[i].Profile.Family]
		}
	}
	bad := (&Options{Programs: programs}).checkPrograms()
	at := slices.IndexFunc(r.Versions, func(v layout.Version) bool { return v.Name == a.Version })
	if at < 0 {
		title := a.VersionTitle
		if title == "" {
			title = a.Version
		}
		r.Versions = append(r.Versions, layout.Version{Name: a.Version, Title: title})
		at = len(r.Versions) - 1
	}
	v := &r.Versions[at]
	for _, p := range programs {
		who := fmt.Sprintf("program %q", p.Target.Name)
		for _, f := range v.Files {
			if f.Prefix == p.Prefix || strings.EqualFold(f.Exe, p.Target.Name) {
				bad = append(bad, fmt.Sprintf("%s: version %s already has %s (%s)", who, v.Name, f.Exe, f.Prefix))
			}
		}
		if slices.ContainsFunc(r.SHA256, func(h string) bool { return strings.EqualFold(h, p.Target.SHA256) }) {
			bad = append(bad, who+": the repository already records this file; one that two versions ship lives in shared/")
		}
		if _, err := os.Lstat(filepath.Join(dir, "targets", a.Version, p.Prefix)); err == nil {
			bad = append(bad, fmt.Sprintf("%s: targets/%s/%s is already there", who, a.Version, p.Prefix))
		}
		r.SHA256 = append(r.SHA256, p.Target.SHA256)
		v.Files = append(v.Files, recordFile(p))
	}
	if len(bad) > 0 {
		slices.Sort(bad)
		return nil, fmt.Errorf("scaffold: %s", strings.Join(bad, "; "))
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}

	moduleFile := path.Join("targets", a.Version, "modules.toml")
	modules := survey.File{Target: programs[0].Target.Name}
	raw, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(moduleFile))) //nolint:gosec // G304: the repository
	switch {
	case err == nil:
		old, err := survey.Unmarshal(raw)
		if err != nil {
			return nil, fmt.Errorf("scaffold: %s: %w", moduleFile, err)
		}
		modules = *old
	case !errors.Is(err, fs.ErrNotExist):
		return nil, err
	}
	empty, err := templates.ReadFile("templates/common/.reddington/functions.toml")
	if err != nil {
		return nil, err
	}
	out := map[string][]byte{}
	var folders []string
	for _, p := range programs {
		entry := moduleEntry(a.Version, p)
		// A program that the module file lists as not started keeps its entry and gets its folder.
		i := slices.IndexFunc(modules.Modules, func(e survey.Entry) bool { return strings.EqualFold(e.File, entry.File) })
		if i < 0 {
			modules.Modules = append(modules.Modules, entry)
		} else {
			e := &modules.Modules[i]
			e.Kind, e.Confirmed, e.Compiler, e.Tables, e.Sources = survey.KindBinary, true, entry.Compiler, entry.Tables, entry.Sources
		}
		list, err := fill(map[string][]byte{"list": empty},
			values(Options{Prefix: p.Prefix, Profile: p.Profile, Target: p.Target}, 0))
		if err != nil {
			return nil, err
		}
		for name, body := range programFiles(a.Version, p, list["list"]) {
			out[name] = body
		}
		folders = append(folders, path.Join("targets", a.Version, p.Prefix))
	}
	if out[moduleFile], err = modules.Marshal(); err != nil {
		return nil, err
	}
	if out[RecordFile], err = marshalVersions(r); err != nil {
		return nil, err
	}
	for name, body := range out {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil { //nolint:gosec // G301: a shared repository
			return nil, err
		}
		if err := os.WriteFile(file, body, 0o644); err != nil { //nolint:gosec // G306: a shared repository
			return nil, err
		}
	}
	return folders, nil
}
