// Package relink links a 32-bit Borland program again with Borland's own linker, with the project's compiled sources in
// place of the original bytes they claim, and compares the result with the original byte for byte. The original is cut
// into pieces; each piece becomes a small object file, so every part the sources do not cover stays where it was.
package relink

import (
	"fmt"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

// The kinds of area a Borland program's image is made of. Each is one segment the linker is given.
var kinds = []struct{ name, segment, class string }{
	{"code", "_TEXT", "CODE"},
	{"data", "_DATA", "DATA"},
	{"init", "_INIT_", "INITDATA"},
	{"exit", "_EXIT_", "EXITDATA"},
	{"const", "CONST", "CONST"},
	{"bss", "_BSS", "BSS"},
}

// Span is the addresses from Start up to, not including, End.
type Span struct {
	Start uint32 `toml:"start"`
	End   uint32 `toml:"end"`
}

func (s Span) has(a uint32) bool { return s.Start <= a && a < s.End }

// Patch is a change to one module of the run-time library before the link: the bytes Old of Module become New.
type Patch struct {
	Module string `toml:"module"`
	Old    string `toml:"old"`
	New    string `toml:"new"`
}

// Library says how the run-time library of the compiler takes part when it is not cut out of the original.
type Library struct {
	// Startup and File are the start-up object and the library, in the compiler's LIB folder.
	Startup string `toml:"startup"`
	File    string `toml:"file"`
	// Own is what is left for the program's own files in each area.
	Own map[string]Span `toml:"own"`
	// StartupNames are the names the start-up object defines itself.
	StartupNames []string `toml:"startup_names"`
	Patch        []Patch  `toml:"patch"`
}

// Config is .reddington/relink.toml: the facts about one program that its link needs.
type Config struct {
	// Image is the file name of the program the linker writes; the export table holds it.
	Image string `toml:"image"`
	// Def is the one line of the module definition file.
	Def string `toml:"def"`
	// LinkTime is the DOS date and time the original was linked at, and ResourceTime the same moment in seconds since
	// 1970: the bytes no link can give.
	LinkTime     uint32 `toml:"link_time"`
	ResourceTime uint32 `toml:"resource_time"`
	// DefaultFlags are the compiler switches of a source whose header names none.
	DefaultFlags string `toml:"default_flags"`
	// Areas are the parts of the image the linker got from objects, by kind: code, data, init, exit, const and bss.
	Areas map[string]Span `toml:"areas"`
	// Thunks holds the import jumps the linker makes.
	Thunks Span `toml:"thunks"`
	// Export is the one name the program exports, and the address it stands at.
	Export struct {
		Name    string `toml:"name"`
		Address uint32 `toml:"address"`
	} `toml:"export"`
	// ImportNames renames imports whose object name differs from the name in the program.
	ImportNames map[string]string `toml:"import_names"`
	Library     *Library          `toml:"library"`
}

// ParseConfig reads a relink.toml and checks that the areas are whole and in order.
func ParseConfig(data []byte) (Config, error) {
	var c Config
	d := toml.NewDecoder(strings.NewReader(string(data)))
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("relink.toml: %w", err)
	}
	if c.Image == "" || c.Image != strings.ToLower(c.Image) || strings.ContainsAny(c.Image, `/\ `) {
		return c, fmt.Errorf("relink.toml: image must be a plain file name in small letters")
	}
	last := uint32(0)
	for _, k := range kinds {
		s, ok := c.Areas[k.name]
		if !ok || s.End < s.Start || s.Start < last {
			return c, fmt.Errorf("relink.toml: areas.%s is missing or out of order (code, data, init, exit, const, bss)", k.name)
		}
		last = s.End
	}
	if len(c.Areas) != len(kinds) {
		return c, fmt.Errorf("relink.toml: areas holds a kind other than code, data, init, exit, const and bss")
	}
	return c, nil
}
