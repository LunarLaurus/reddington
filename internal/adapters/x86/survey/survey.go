// Package survey lists the programs in a game's folder and proposes, by fixed rules, which are the game's own: the facts
// each file states about itself (version resource, linker, date, imports, the names of other files it holds, the
// notices of libraries built into it) and a kind with the reason for it. A person confirms each kind; the survey only
// proposes, and the same folder always gives the same proposal.
package survey

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"reddington/internal/adapters/x86/ne"
	"reddington/internal/adapters/x86/pe"
)

// The kinds of module.
const (
	KindBinary     = "binary"      // the product's own code: to be matched and counted in its total
	KindThirdParty = "third-party" // another maker's module: counted on its own, outside the game's total
	KindLauncher   = "launcher"    // another maker's program that starts the game
	KindSystem     = "system"      // part of Windows: listed, never counted
	KindUnknown    = "unknown"     // nothing settles it: a person decides
)

// Module is one program or DLL of the folder.
type Module struct {
	// File is the path below the folder, with forward slashes.
	File string
	// Format is "pe" or "ne".
	Format string
	// Kind is the proposed kind, one of the Kind constants; Why gives the rule that chose it.
	Kind, Why string
	// Maker, Product, Description and Version are CompanyName, ProductName, FileDescription and FileVersion of the
	// version resource; empty when the file has none or the value is empty.
	Maker, Product, Description, Version string
	// Linker is the PE linker version, "5.10"; empty for NE files.
	Linker string
	// Date is the PE time stamp as a UTC date, "1998-07-03"; empty when the stamp is 0 or the file is NE.
	Date string
	// CodeBytes is the size of the code: the code sections of a PE, the code segments of an NE.
	CodeBytes int
	// Uses are the other files of the folder this one imports from or names in its bytes, as a DLL loaded by name or a
	// program it starts. Sorted.
	Uses []string
	// Notices are the libraries whose notice text the file holds, a sign that their code is built into it. Sorted.
	Notices []string
	// Segments are the code segments of an NE program, by number; nil for a PE.
	Segments []Segment
}

// Segment is one code segment of an NE program.
type Segment struct {
	Number int `toml:"number"`
	Bytes  int `toml:"bytes"`
}

// notices maps a text found in a file to the library it shows.
var notices = []struct{ text, library string }{
	{"Microsoft Visual C++ Runtime Library", "Microsoft C run-time library"},
	{"AfxWnd", "MFC"},
	{"Compuware Corporation", "SmartHeap"},
	{"SmartHeap", "SmartHeap"},
	{"Borland C++ - Copyright", "Borland C++ run-time library"},
}

// ErrNoTarget reports a target that is not a program of the folder.
var ErrNoTarget = errors.New("survey: the target is not a program in the folder")

// Read lists the programs below dir, in path order, and proposes a kind for each. target is the game's program, a path
// below dir; it is the game's by definition, and the other kinds follow from it.
func Read(dir, target string) ([]Module, error) {
	type file struct {
		mod  Module
		data []byte
	}
	var files []file
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(p) //nolint:gosec // G304: the folder is the caller's choice
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		if m, ok := facts(filepath.ToSlash(rel), data); ok {
			files = append(files, file{m, data})
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("survey: %w", err)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].mod.File < files[j].mod.File })

	byName := map[string]string{} // upper-case base name, also without extension, to the file
	for _, f := range files {
		base := strings.ToUpper(path.Base(f.mod.File))
		byName[base] = f.mod.File
		byName[strings.TrimSuffix(base, path.Ext(base))] = f.mod.File
	}
	targetFile := ""
	for _, f := range files {
		if strings.EqualFold(f.mod.File, filepath.ToSlash(target)) {
			targetFile = f.mod.File
		}
	}
	if targetFile == "" {
		return nil, fmt.Errorf("%w: %s", ErrNoTarget, target)
	}

	mods := make([]Module, len(files))
	for i, f := range files {
		f.mod.Uses = uses(f.mod.File, f.data, byName)
		mods[i] = f.mod
	}
	classify(mods, targetFile)
	return mods, nil
}

// LinkerVersion is the linker version a PE file's optional header states, such as "5.10".
func LinkerVersion(data []byte) (string, error) {
	if _, err := pe.Parse(data); err != nil {
		return "", err
	}
	return linkerVersion(data, int(binary.LittleEndian.Uint32(data[0x3c:]))), nil
}

// linkerVersion reads the version from the PE file whose signature is at at.
func linkerVersion(data []byte, at int) string {
	return fmt.Sprintf("%d.%02d", data[at+24+2], data[at+24+3])
}

// facts reads what a file states about itself; ok is false when it is neither a PE nor an NE program.
func facts(name string, data []byte) (m Module, ok bool) {
	m.File = name
	if img, err := pe.Parse(data); err == nil {
		m.Format = "pe"
		at := int(binary.LittleEndian.Uint32(data[0x3c:]))
		if stamp := binary.LittleEndian.Uint32(data[at+8:]); stamp != 0 {
			m.Date = time.Unix(int64(stamp), 0).UTC().Format("2006-01-02")
		}
		m.Linker = linkerVersion(data, at)
		for _, s := range img.Sections {
			if s.Characteristics&0x20 != 0 {
				m.CodeBytes += int(s.VirtualSize)
			}
		}
	} else if img, err := ne.Parse(data); err == nil {
		m.Format = "ne"
		for _, s := range img.Segments {
			if s.Code {
				m.CodeBytes += len(s.Data)
				m.Segments = append(m.Segments, Segment{Number: s.Number, Bytes: len(s.Data)})
			}
		}
	} else {
		return m, false
	}
	v := VersionStrings(data)
	m.Maker, m.Product, m.Description, m.Version = v["CompanyName"], v["ProductName"], v["FileDescription"], v["FileVersion"]
	for _, n := range notices {
		if bytes.Contains(data, []byte(n.text)) && !contains(m.Notices, n.library) {
			m.Notices = append(m.Notices, n.library)
		}
	}
	sort.Strings(m.Notices)
	return m, true
}

// uses lists the other files of the folder that data names: by import (the names are in the file as text) or as a file
// to load or start. A name counts when it is whole: not part of a longer name.
func uses(self string, data []byte, byName map[string]string) []string {
	upper := bytes.ToUpper(data)
	var out []string
	seen := map[string]bool{self: true}
	names := make([]string, 0, len(byName))
	for n := range byName {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		file := byName[n]
		if seen[file] || !strings.Contains(n, ".") {
			continue
		}
		if wholeName(upper, []byte(n)) || wholeName(upper, utf16Bytes(n)) {
			seen[file] = true
			out = append(out, file)
		}
	}
	if img, err := ne.Parse(data); err == nil {
		for _, mod := range img.Modules {
			if file, ok := byName[strings.ToUpper(mod)]; ok && !seen[file] {
				seen[file] = true
				out = append(out, file)
			}
		}
	}
	sort.Strings(out)
	return out
}

// wholeName reports whether name occurs in data with no letter, digit or underscore just before it.
func wholeName(data, name []byte) bool {
	for at := bytes.Index(data, name); at >= 0; {
		if at == 0 || !isNameByte(data[at-1]) {
			return true
		}
		next := bytes.Index(data[at+1:], name)
		if next < 0 {
			return false
		}
		at += 1 + next
	}
	return false
}

func isNameByte(c byte) bool {
	return c == '_' || c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z'
}

// classify proposes each module's kind. The rules, first match wins: the target is the game's; a module whose version
// resource names Microsoft is Windows'; one that names another maker is a launcher when it names the target and a third
// party's otherwise; one with no maker is the game's when the target reaches it through the game's own modules, and
// unknown when it does not.
func classify(mods []Module, target string) {
	index := map[string]int{}
	for i, m := range mods {
		index[m.File] = i
	}
	for i := range mods {
		m := &mods[i]
		switch {
		case m.File == target:
			m.Kind, m.Why = KindBinary, "the product's main program"
		case strings.Contains(strings.ToLower(m.Maker), "microsoft"):
			m.Kind, m.Why = KindSystem, "its version resource names "+m.Maker
		case m.Maker != "" && contains(m.Uses, target):
			m.Kind, m.Why = KindLauncher, fmt.Sprintf("it names %s, and its version resource names %s", target, m.Maker)
		case m.Maker != "":
			m.Kind, m.Why = KindThirdParty, "its version resource names "+m.Maker
		}
	}
	// What the target reaches through modules with no maker is the game's.
	queue := []string{target}
	reached := map[string]string{target: ""}
	for len(queue) > 0 {
		at := queue[0]
		queue = queue[1:]
		for _, used := range mods[index[at]].Uses {
			if _, done := reached[used]; done || mods[index[used]].Kind != "" {
				continue
			}
			reached[used] = at
			queue = append(queue, used)
		}
	}
	for i := range mods {
		m := &mods[i]
		if m.Kind != "" {
			continue
		}
		if from, ok := reached[m.File]; ok {
			m.Kind, m.Why = KindBinary, fmt.Sprintf("no maker in its version resource, and %s uses it", from)
		} else {
			m.Kind, m.Why = KindUnknown, "no maker in its version resource, and the main program does not use it"
		}
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
