package x86gate

import (
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/layout"
	"reddington/internal/settings"
)

// inProgram moves the default files of a command into the folder of the program it acts on, in a repository whose record
// has [[version]] entries: the program whose folder the command runs in, else the only one. A file a flag or the
// environment named stays as named, and a repository without versions is left alone.
func inProgram(set *settings.Set) error {
	place, err := layout.Find(".")
	if err != nil {
		return err
	}
	return programDefaults(set, place)
}

// programDefaults is inProgram for a place already found.
func programDefaults(set *settings.Set, place layout.Place) error {
	if len(place.Record.Versions) == 0 {
		return nil
	}
	below := func(rel string) string { return filepath.Join(place.Up, filepath.FromSlash(rel)) }
	return set.MapDefaults(func(key, value string) (string, error) {
		name := filepath.ToSlash(value)
		switch {
		case key == settings.X86Root.Key:
			return place.Up, nil
		case name == layout.RecordFile:
			return below(name), nil
		case name != ".reddington/functions.toml" && name != ".reddington/open.toml" && name != ".reddington/modules.toml" &&
			name != "ghidra_functions.txt" && name != "tables" && !strings.HasPrefix(name, "tables/"):
			return value, nil
		}
		unit, err := place.Select()
		if err != nil {
			return "", err
		}
		switch name {
		case ".reddington/modules.toml":
			return below(unit.Modules()), nil
		case ".reddington/functions.toml", ".reddington/open.toml":
			return below(unit.List(strings.TrimPrefix(name, ".reddington/"))), nil
		}
		return below(unit.Path(name)), nil
	})
}

// placeGate is inProgram for the commands that compile. Source paths are written from the repository's top, so from a
// folder below it they move there first; see enterTop.
func placeGate(c *common) error {
	place, err := layout.Find(".")
	if err != nil {
		return err
	}
	if len(place.Record.Versions) == 0 || place.Up == "." {
		return programDefaults(c.set, place)
	}
	if _, err := place.Select(); err != nil {
		return programDefaults(c.set, place) // no program to act on: the files have to be named
	}
	var given []*string
	for key, p := range c.paths {
		if c.set.Source(key) != "default" {
			given = append(given, p)
		}
	}
	// An include folder or a list file is read from where the person stands when it is there, else from the top.
	for _, list := range []*[]string{c.includeDirs, c.importLibs, c.importDefs, c.solved} {
		for i := 0; list != nil && i < len(*list); i++ {
			if _, err := os.Stat((*list)[i]); err == nil {
				given = append(given, &(*list)[i])
			}
		}
	}
	// --donor is PROJECTDIR=TARGET: two paths.
	var donors [][2]string
	if c.donors != nil {
		for _, d := range *c.donors {
			dir, target, _ := strings.Cut(d, "=")
			donors = append(donors, [2]string{dir, target})
		}
		for i := range donors {
			given = append(given, &donors[i][0], &donors[i][1])
		}
	}
	// The command is the whole of the process's work; run goes back for a caller that lives on.
	if _, _, err := enterTop(given...); err != nil {
		return err
	}
	for i, d := range donors {
		if strings.Contains((*c.donors)[i], "=") {
			(*c.donors)[i] = d[0] + "=" + d[1]
		}
	}
	place.Up = "."
	return programDefaults(c.set, place)
}

// enterTop moves a command that compiles the sources of a repository with [[version]] entries to the repository's top,
// which the source paths are written from. A relative path the person gave is read from where they stand. It returns the
// program the command acts on and the way back; in any other repository it does nothing and the unit is nil.
func enterTop(paths ...*string) (*layout.Unit, func(), error) {
	stay := func() {}
	place, err := layout.Find(".")
	if err != nil || len(place.Record.Versions) == 0 {
		return nil, stay, err
	}
	unit, err := place.Select()
	if err != nil {
		return nil, stay, err
	}
	if place.Up == "." {
		return &unit, stay, nil
	}
	for _, p := range paths {
		if *p != "" && !filepath.IsAbs(*p) {
			*p = filepath.Join(filepath.FromSlash(place.Below), *p)
		}
	}
	back, err := os.Getwd()
	if err != nil {
		return nil, stay, err
	}
	if err := os.Chdir(place.Up); err != nil {
		return nil, stay, err
	}
	return &unit, func() { _ = os.Chdir(back) }, nil
}
