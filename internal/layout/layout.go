package layout

import (
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// Unit is one program whose files are kept together: a version's file, a shared file, or the one program at the root.
type Unit struct {
	// Dir is the unit's folder below the repository's top, with forward slashes: "." for a program at the root.
	Dir string
	// Versions are the versions that ship the file, in the record's order; none for a program at the root.
	Versions []string
	// Shared is true for a file of shared/.
	Shared bool
	// File is the record's description of the program.
	File File
}

// Flat reports whether the unit's files are at the top of the repository, the way of a record without versions.
func (u Unit) Flat() bool { return u.Dir == "." }

// Name is how a person names the unit: "4.0/c1", or "shared/c1".
func (u Unit) Name() string {
	switch {
	case u.Flat():
		return u.File.Prefix
	case u.Shared:
		return "shared/" + u.File.Prefix
	}
	return u.Versions[0] + "/" + u.File.Prefix
}

// Path is the place of a file of the unit, below the repository's top.
func (u Unit) Path(rel string) string { return path.Join(u.Dir, rel) }

// Src is the folder of the unit's sources.
func (u Unit) Src() string { return u.Path("src") }

// Ghidra is the unit's plain list of function starts.
func (u Unit) Ghidra() string { return u.Path("ghidra_functions.txt") }

// Tables is the folder of the unit's tables.
func (u Unit) Tables() string { return u.Path("tables") }

// List is the place of one of the unit's lists: functions.toml, open.toml, queue.toml or symbols.toml.
func (u Unit) List(name string) string {
	if u.Flat() {
		return path.Join(".reddington", name)
	}
	return u.Path(name)
}

// Modules is the module file that says whose code each program of the unit's release is: one for each version.
func (u Unit) Modules() string {
	switch {
	case u.Flat():
		return ".reddington/modules.toml"
	case len(u.Versions) == 0:
		return u.Path("modules.toml")
	}
	return path.Join("targets", u.Versions[0], "modules.toml")
}

// Units are every program of the record, each once: a shared file at the first version that lists it. A record without
// versions gives its one program, at the root.
func (r Record) Units() []Unit {
	if len(r.Versions) == 0 {
		return []Unit{{Dir: ".", File: File{Prefix: r.Prefix, Title: r.Title, Exe: r.Exe, Compiler: r.Compiler, Flags: r.Flags,
			CodeEnd: r.CodeEnd}}}
	}
	var out []Unit
	done := map[string]bool{}
	for _, v := range r.Versions {
		for _, f := range v.Files {
			i := slices.IndexFunc(r.Shared, func(s Shared) bool { return s.Prefix == f.Prefix && slices.Contains(s.Versions, v.Name) })
			if i < 0 {
				out = append(out, Unit{Dir: path.Join("targets", v.Name, f.Prefix), Versions: []string{v.Name}, File: f})
				continue
			}
			if done[f.Prefix] {
				continue
			}
			done[f.Prefix] = true
			var ships []string
			for _, w := range r.Versions {
				if slices.Contains(r.Shared[i].Versions, w.Name) {
					ships = append(ships, w.Name)
				}
			}
			out = append(out, Unit{Dir: path.Join("shared", f.Prefix), Versions: ships, Shared: true, File: f})
		}
	}
	return out
}

// Place is where a command runs: the repository it is in and the folder below its top.
type Place struct {
	// Up leads from the working folder to the repository's top, "." at the top. It is never an absolute path, so a mapped
	// drive cannot give the two different spellings.
	Up string
	// Below is the working folder below the top, with forward slashes: "." at the top.
	Below  string
	Record Record
}

// Find looks for the record in dir and the folders above it. Without one, dir is its own top.
func Find(dir string) (Place, error) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return Place{}, err
	}
	at, up, below := abs, dir, "."
	for {
		if _, err := os.Stat(filepath.Join(at, filepath.FromSlash(RecordFile))); err == nil {
			r, _, err := Load(at)
			return Place{Up: up, Below: below, Record: r}, err
		}
		parent := filepath.Dir(at)
		if parent == at {
			return Place{Up: dir, Below: "."}, nil
		}
		below = path.Join(filepath.Base(at), below)
		at, up = parent, filepath.Join(up, "..")
	}
}

// Select is the program a command acts on when no flag names its files: the one whose folder the command runs in, else
// the only one.
func (p Place) Select() (Unit, error) {
	units := p.Record.Units()
	if len(units) == 1 {
		return units[0], nil
	}
	var names []string
	for _, u := range units {
		if p.Below == u.Dir || strings.HasPrefix(p.Below, u.Dir+"/") {
			return u, nil
		}
		names = append(names, u.Dir)
	}
	return Unit{}, fmt.Errorf("the repository holds several programs: run this from one of their folders (%s), or name the "+
		"files with the command's flags", strings.Join(names, ", "))
}
