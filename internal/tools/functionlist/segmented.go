package functionlist

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/pelletier/go-toml/v2"

	"reddington/internal/tools/headers"
)

// SegItem is one matched function of a 16-bit program, whose address is segment:offset.
type SegItem struct {
	Name, Symbol, Source, Address string
	Segment, Offset, Size         int
	Flags                         string
}

// Module is what the list of a 16-bit program needs of its entry in .reddington/modules.toml.
type Module struct {
	// File is the program, for example SIMANTW.EXE.
	File string
	// Sources is the pattern of its source files, relative to the project: src/simantw/*.c.
	Sources string
	// Compiler is the compiler profile the gate uses for it.
	Compiler string
}

// FindModule returns the module called file of .reddington/modules.toml below root.
func FindModule(root, file string) (Module, error) {
	return FindModuleIn(filepath.Join(root, ".reddington", "modules.toml"), file)
}

// FindModuleIn reads the module file at modules and returns the module called file, in any case.
func FindModuleIn(modules, file string) (Module, error) {
	data, err := os.ReadFile(modules) //nolint:gosec // G304: the project's module file
	if err != nil {
		return Module{}, errors.New("no .reddington/modules.toml to read the module from")
	}
	var doc struct {
		Module []struct {
			File     string `toml:"file"`
			Sources  string `toml:"sources"`
			Compiler string `toml:"compiler"`
		} `toml:"module"`
	}
	if err := toml.Unmarshal(data, &doc); err != nil {
		return Module{}, fmt.Errorf(".reddington/modules.toml: %w", err)
	}
	for _, m := range doc.Module {
		if strings.EqualFold(m.File, file) {
			if m.Sources == "" {
				return Module{}, fmt.Errorf("the module %s of .reddington/modules.toml names no sources", m.File)
			}
			return Module{m.File, m.Sources, m.Compiler}, nil
		}
	}
	return Module{}, fmt.Errorf("no module %s in .reddington/modules.toml", file)
}

// CollectSegmented reads every MATCH header of the files the module's sources name, sorted by segment and then offset. A
// function in a file of its own is named by the file and its symbol is an underscore and that name, as the C compiler writes
// it; a file with several functions names each by the file and its address and leaves the symbol out. A MATCH with no size or
// no flags is an error.
func CollectSegmented(root string, m Module) ([]SegItem, error) {
	return collectSegmented(root, m, "MATCH")
}

// CollectSegmentedOpen lists the OPEN functions in the same way, for the gate to score. One whose header gives no size or
// no switches is left out.
func CollectSegmentedOpen(root string, m Module) ([]SegItem, error) {
	return collectSegmented(root, m, "OPEN")
}

func collectSegmented(root string, m Module, state string) ([]SegItem, error) {
	files, err := headers.Glob(root, m.Sources)
	if err != nil {
		return nil, err
	}
	sort.Strings(files)
	var items []SegItem
	for _, f := range files {
		text, err := headers.ReadText(f)
		if err != nil {
			return nil, err
		}
		var matched []*headers.SegHeader
		for _, line := range headers.Lines(text) {
			if h := headers.ParseSegmented(line); h != nil && h.State == state && (state == "MATCH" || h.HasSize && h.Flags != "") {
				matched = append(matched, h)
			}
		}
		base := filepath.Base(f)
		stem := strings.TrimSuffix(base, filepath.Ext(base))
		rel, err := filepath.Rel(root, f)
		if err != nil {
			return nil, err
		}
		for _, h := range matched {
			if !h.HasSize {
				return nil, &Error{base + ": MATCH with no size"}
			}
			if h.Flags == "" {
				return nil, &Error{base + ": MATCH with no flags"}
			}
			item := SegItem{Name: stem, Symbol: "_" + stem, Source: filepath.ToSlash(rel), Address: h.Address, Segment: h.Segment,
				Offset: h.Offset, Size: h.Size, Flags: h.Flags}
			if len(matched) > 1 {
				item.Name = fmt.Sprintf("%s_%d_%04x", stem, h.Segment, h.Offset)
				item.Symbol = ""
			}
			items = append(items, item)
		}
	}
	sort.SliceStable(items, func(i, j int) bool {
		if items[i].Segment != items[j].Segment {
			return items[i].Segment < items[j].Segment
		}
		return items[i].Offset < items[j].Offset
	})
	return items, nil
}

// SegmentedBanner is the two comment lines of the list of a 16-bit program: the program, and what checks the list.
func SegmentedBanner(file, compiler, symbols string) string {
	return fmt.Sprintf("# %s functions whose header says MATCH: segment:offset, size and switches only, no bytes.\n"+
		"# Checked by reddington-x86gate with --compiler %s and --symbols %s.\n", file, compiler, symbols)
}

// BuildSegmented renders the list of a 16-bit program as TOML text. The output is deterministic.
func BuildSegmented(items []SegItem, banner string) string {
	var b strings.Builder
	b.WriteString(banner + "\n")
	for i, it := range items {
		if i > 0 {
			b.WriteString("\n")
		}
		b.WriteString("[[function]]\n")
		fmt.Fprintf(&b, "name = \"%s\"\n", it.Name)
		if it.Symbol != "" {
			fmt.Fprintf(&b, "symbol = \"%s\"\n", it.Symbol)
		}
		fmt.Fprintf(&b, "source = \"%s\"\naddress = \"%s\"\nsize = %d\nflags = \"%s\"\n", it.Source, it.Address, it.Size, it.Flags)
	}
	return b.String()
}
