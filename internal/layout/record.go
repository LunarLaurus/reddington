// Package layout says what a repository's scaffold record holds and where each of its programs keeps its files.
//
// A record with [[version]] entries has a folder for every program of every version, targets/<version>/<prefix>/, and
// shared/<prefix>/ for a program whose bytes are the same in several versions. A record without them, and a repository
// with no record, keeps its one program's files at the root. Every command finds a program's files through this package.
package layout

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// RecordFile is the record's path in a repository.
const RecordFile = ".reddington/scaffold.toml"

// SharedInclude is the one folder shared_include may name: the compiler profiles search it below the repository's top.
const SharedInclude = "include"

// Record is .reddington/scaffold.toml.
type Record struct {
	ID        string `toml:"id"`
	Title     string `toml:"title"`
	Publisher string `toml:"publisher"`
	Build     string `toml:"build"`
	Rights    string `toml:"rights"`
	Owner     string `toml:"owner"`
	// Prefix, Flags, Compiler, Exe and CodeEnd describe the one program of a record without versions.
	Prefix   string `toml:"prefix,omitempty"`
	Flags    string `toml:"flags,omitempty"`
	Compiler string `toml:"compiler,omitempty"`
	Exe      string `toml:"exe,omitempty"`
	CodeEnd  string `toml:"code_end,omitempty"`
	// LibraryEnd and MainLine are the one program's too, when the project records them.
	LibraryEnd string `toml:"library_end,omitempty"`
	MainLine   string `toml:"main_line,omitempty"`
	// SharedInclude is "include" when the programs share a header folder.
	SharedInclude string `toml:"shared_include,omitempty"`
	// SHA256 are the hashes of every program file, which "reddington tools public-check" refuses to see committed.
	SHA256 []string `toml:"sha256"`
	// RuntimeLabel is how the page names the compiler's run-time library; the generic label when empty.
	RuntimeLabel string `toml:"runtime_label,omitempty"`
	// ExtraChecks are commands the project's own check workflow runs after the template's, one step each.
	ExtraChecks []string `toml:"extra_checks,omitempty"`
	// Basis says who found each figure of the page: "reproduced" or "contributor-claimed". A table, so it comes late.
	Basis map[string]string `toml:"basis,omitempty"`
	// Versions are the releases of the program that the repository decompiles.
	Versions []Version `toml:"version,omitempty"`
	// Shared names the programs whose bytes are the same in several versions.
	Shared []Shared `toml:"shared,omitempty"`
}

// Version is one release of the program.
type Version struct {
	// Name is the version's folder and page name.
	Name  string `toml:"name"`
	Title string `toml:"title"`
	Files []File `toml:"file"`
}

// File is one program file of a version.
type File struct {
	// Prefix is the file's folder and page name, and the prefix of its source names; unique within its version.
	Prefix     string `toml:"prefix"`
	Title      string `toml:"title"`
	Exe        string `toml:"exe"`
	Compiler   string `toml:"compiler"`
	Flags      string `toml:"flags"`
	CodeEnd    string `toml:"code_end"`
	LibraryEnd string `toml:"library_end,omitempty"`
	MainLine   string `toml:"main_line,omitempty"`
	SHA256     string `toml:"sha256"`
	// OldSrc is where the sources lay before the program had a folder of its own, for the page's history.
	OldSrc string `toml:"old_src,omitempty"`
}

// Shared is a program that several versions ship byte for byte: it lives in shared/<prefix>/ and is matched once.
type Shared struct {
	Prefix   string   `toml:"prefix"`
	SHA256   string   `toml:"sha256"`
	Versions []string `toml:"versions"`
}

// namePattern is what a version's name and a file's prefix may be: they are folder names and parts of a page address.
var (
	namePattern = regexp.MustCompile(`^[A-Za-z0-9_-][A-Za-z0-9._-]*$`)
	hashPattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)
)

// NameProblem says why text cannot be a version's name or a file's prefix, or nothing when it can.
func NameProblem(text string) string {
	if namePattern.MatchString(text) {
		return ""
	}
	return fmt.Sprintf("%q: use letters, digits, dot, hyphen and underscore, not starting with a dot", text)
}

// Load reads the record of the repository at root. It reports false, and no error, when there is none. A record with
// versions is checked.
func Load(root string) (Record, bool, error) {
	var r Record
	raw, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(RecordFile))) //nolint:gosec // G304: the project's record
	if errors.Is(err, fs.ErrNotExist) {
		return r, false, nil
	}
	if err != nil {
		return r, false, err
	}
	if err := toml.Unmarshal(raw, &r); err != nil {
		return r, false, fmt.Errorf("%s: %w", RecordFile, err)
	}
	if err := r.Validate(); err != nil {
		return r, false, err
	}
	return r, true, nil
}

// Validate refuses a layout that names a folder it cannot have, or that would match the same bytes twice. A record with
// no versions and no shared entries has nothing to check here.
func (r Record) Validate() error {
	var bad []string
	add := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	if r.SharedInclude != "" && r.SharedInclude != SharedInclude {
		add("shared_include = %q: the shared headers are the folder %q", r.SharedInclude, SharedInclude)
	}
	if len(r.Versions) == 0 {
		if len(r.Shared) > 0 {
			add("[[shared]] needs [[version]] entries")
		}
		return problems(bad)
	}
	if r.Prefix != "" || r.Exe != "" || r.Compiler != "" || r.Flags != "" || r.CodeEnd != "" {
		add("a record with [[version]] names prefix, exe, compiler, flags and code_end in [[version.file]] only")
	}
	listed := map[string]bool{}
	for _, h := range r.SHA256 {
		listed[strings.ToLower(h)] = true
	}
	versions := map[string]bool{}
	for _, v := range r.Versions {
		if msg := NameProblem(v.Name); msg != "" {
			add("version name %s", msg)
		}
		if versions[strings.ToLower(v.Name)] {
			add("version %q is named twice", v.Name)
		}
		versions[strings.ToLower(v.Name)] = true
		if v.Title == "" {
			add("version %q has no title", v.Name)
		}
		if len(v.Files) == 0 {
			add("version %q has no [[version.file]]", v.Name)
		}
		files := map[string]bool{}
		for _, f := range v.Files {
			where := v.Name + "/" + f.Prefix
			if msg := NameProblem(f.Prefix); msg != "" {
				add("version %q: prefix %s", v.Name, msg)
			}
			if files[strings.ToLower(f.Prefix)] {
				add("%s is listed twice", where)
			}
			files[strings.ToLower(f.Prefix)] = true
			if f.Title == "" || f.Exe == "" || f.Compiler == "" {
				add("%s needs title, exe and compiler", where)
			}
			switch {
			case !hashPattern.MatchString(f.SHA256):
				add("%s: sha256 is the 64 hex digits of the file", where)
			case !listed[strings.ToLower(f.SHA256)]:
				add("%s: add its sha256 to the sha256 list too, which public-check reads", where)
			}
		}
	}
	bad = append(bad, r.sharedProblems()...)
	return problems(bad)
}

// sharedProblems checks the [[shared]] entries against the files of the versions.
func (r Record) sharedProblems() []string {
	var bad []string
	add := func(format string, args ...any) { bad = append(bad, fmt.Sprintf(format, args...)) }
	entries := map[string]bool{}
	covered := map[string]bool{} // version, prefix
	for _, s := range r.Shared {
		if msg := NameProblem(s.Prefix); msg != "" {
			add("shared prefix %s", msg)
		}
		key := strings.ToLower(s.Prefix + " " + s.SHA256)
		if entries[key] {
			add("shared %q is listed twice with one sha256", s.Prefix)
		}
		entries[key] = true
		if len(s.Versions) < 2 {
			add("shared %q: name the two or more versions that ship it", s.Prefix)
		}
		var first *File
		for _, name := range s.Versions {
			f, ok := r.file(name, s.Prefix)
			if !ok {
				add("shared %q: version %q has no file of that prefix", s.Prefix, name)
				continue
			}
			if !strings.EqualFold(f.SHA256, s.SHA256) {
				add("shared %q: the sha256 is not that of %s/%s", s.Prefix, name, f.Prefix)
			}
			covered[name+"/"+f.Prefix] = true
			if first == nil {
				first = &f
			} else if f.Exe != first.Exe || f.Compiler != first.Compiler || f.Flags != first.Flags || f.CodeEnd != first.CodeEnd ||
				f.LibraryEnd != first.LibraryEnd || f.MainLine != first.MainLine {
				add("shared %q: the versions that ship it must give the same exe, compiler, flags and ends", s.Prefix)
			}
		}
	}
	// Two shared entries of one prefix would have one folder.
	folders := map[string]bool{}
	for _, s := range r.Shared {
		if folders[strings.ToLower(s.Prefix)] {
			add("shared %q is listed twice: one folder holds one file", s.Prefix)
		}
		folders[strings.ToLower(s.Prefix)] = true
	}
	owner := map[string]string{} // sha256 to the first version that has it
	for _, v := range r.Versions {
		for _, f := range v.Files {
			h := strings.ToLower(f.SHA256)
			if h == "" {
				continue
			}
			other, seen := owner[h]
			if !seen {
				owner[h] = v.Name + "/" + f.Prefix
				continue
			}
			if !covered[v.Name+"/"+f.Prefix] || !covered[other] {
				add("%s and %s/%s are the same file: give it one [[shared]] entry", other, v.Name, f.Prefix)
			}
		}
	}
	return bad
}

func (r Record) file(version, prefix string) (File, bool) {
	for _, v := range r.Versions {
		if v.Name == version {
			i := slices.IndexFunc(v.Files, func(f File) bool { return f.Prefix == prefix })
			if i >= 0 {
				return v.Files[i], true
			}
		}
	}
	return File{}, false
}

func problems(bad []string) error {
	if len(bad) == 0 {
		return nil
	}
	slices.Sort(bad)
	return fmt.Errorf("%s: %s", RecordFile, strings.Join(slices.Compact(bad), "; "))
}
