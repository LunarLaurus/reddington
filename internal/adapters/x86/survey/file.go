package survey

import (
	"bytes"
	"fmt"

	"github.com/pelletier/go-toml/v2"
)

// fileHeader opens every module file, so whoever reads one knows which parts a person owns.
const fileHeader = `# The modules of this program, written by "reddington-x86gate survey" from its folder. Do not edit the facts by
# hand: they are read from each file again on every survey. A person owns "kind" once "confirmed = true", and owns
# "compiler", "tables" and "sources"; the survey keeps those as they are.
`

// File is the module file, .reddington/modules.toml.
type File struct {
	// Target is the game's program, the module the kinds are proposed from.
	Target string `toml:"target"`
	// Modules are the folder's programs in path order.
	Modules []Entry `toml:"module"`
	// Dropped are the confirmed or described files of an earlier file that the folder no longer holds. Not written.
	Dropped []string `toml:"-"`
}

// Entry is one module: the survey's facts and proposal, and what a person decided.
type Entry struct {
	File        string    `toml:"file"`
	Format      string    `toml:"format"`
	Kind        string    `toml:"kind"`
	Confirmed   bool      `toml:"confirmed"`
	Why         string    `toml:"why"`
	Maker       string    `toml:"maker"`
	Product     string    `toml:"product"`
	Description string    `toml:"description"`
	Version     string    `toml:"version"`
	Linker      string    `toml:"linker"`
	Date        string    `toml:"date"`
	CodeBytes   int       `toml:"code_bytes"`
	Uses        []string  `toml:"uses"`
	Notices     []string  `toml:"notices"`
	Segments    []Segment `toml:"segments,omitempty"`
	// Compiler, Tables and Sources say how the module is matched: the gate's compiler profile, the folder with its
	// functions.csv, and the glob of its source files. A person writes them; empty for a module not being matched.
	Compiler string `toml:"compiler,omitempty"`
	Tables   string `toml:"tables,omitempty"`
	Sources  string `toml:"sources,omitempty"`
	// Library are the address ranges of libraries built into the module, which a person marks where the module has no
	// tables: the report counts the rest of its code as the program's own.
	Library []Range `toml:"library,omitempty"`
	// Gate is the gate table of the module, written by reddington-x86gate regress --csv: the report counts the MATCH
	// lines the gate confirms.
	Gate string `toml:"gate,omitempty"`
}

// Range is a stretch of a module's code: Start and End are addresses as in the header lines ("4:0000" in one segment of
// a 16-bit program, "0x00401000" in a PE), End not included. Name says what it is, Basis how it is known.
type Range struct {
	Start string `toml:"start"`
	End   string `toml:"end"`
	Name  string `toml:"name"`
	Basis string `toml:"basis"`
}

// Merge makes the module file for a survey. From an earlier file it keeps, for each module still in the folder, a
// confirmed kind and the person's fields; a module the folder no longer holds is listed in Dropped. old may be nil.
func Merge(old *File, target string, mods []Module) File {
	earlier := map[string]Entry{}
	if old != nil {
		for _, e := range old.Modules {
			earlier[e.File] = e
		}
	}
	f := File{Target: target}
	for _, m := range mods {
		e := Entry{File: m.File, Format: m.Format, Kind: m.Kind, Why: m.Why, Maker: m.Maker, Product: m.Product,
			Description: m.Description, Version: m.Version, Linker: m.Linker, Date: m.Date, CodeBytes: m.CodeBytes,
			Uses: nonNil(m.Uses), Notices: nonNil(m.Notices), Segments: m.Segments}
		if p, ok := earlier[m.File]; ok {
			// A file from before the kind was renamed says "game".
			if p.Kind == "game" {
				p.Kind = KindBinary
			}
			if p.Confirmed {
				e.Confirmed = true
				if p.Kind != m.Kind {
					e.Why = fmt.Sprintf("confirmed by a person; the survey proposes %s (%s)", m.Kind, m.Why)
				} else {
					e.Why = "confirmed by a person: " + m.Why
				}
				e.Kind = p.Kind
			}
			e.Compiler, e.Tables, e.Sources, e.Library, e.Gate = p.Compiler, p.Tables, p.Sources, p.Library, p.Gate
			delete(earlier, m.File)
		}
		f.Modules = append(f.Modules, e)
	}
	if old != nil {
		for _, e := range old.Modules {
			if _, gone := earlier[e.File]; gone {
				f.Dropped = append(f.Dropped, e.File)
			}
		}
	}
	return f
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// Marshal writes the file: the header, then the TOML.
func (f File) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString(fileHeader)
	buf.WriteString("\n")
	enc := toml.NewEncoder(&buf)
	enc.SetIndentTables(false)
	if err := enc.Encode(f); err != nil {
		return nil, fmt.Errorf("survey: write the module file: %w", err)
	}
	return buf.Bytes(), nil
}

// Unmarshal reads a module file.
func Unmarshal(b []byte) (*File, error) {
	var f File
	if err := toml.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("survey: read the module file: %w", err)
	}
	return &f, nil
}
