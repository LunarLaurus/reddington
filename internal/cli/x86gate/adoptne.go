package x86gate

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/adapters/x86/mapsym"
	"reddington/internal/adapters/x86/ne"
	"reddington/internal/foreign"
)

// adoptNE is what adopt is given for a 16-bit program.
type adoptNE struct {
	target, symbols, from, sources, out, flags string
	headers, learn                             []string
}

// run writes a first draft for each function of a 16-bit program that has a decompiler's export and no source in
// sources: the export of scripts/ghidra/ExportDecompiled.java, with its addresses named from the .SYM file and its types
// made the compiler's. A draft is headed OPEN: it is no match until the gate says so.
func (a adoptNE) run(stdout io.Writer) error {
	data, err := os.ReadFile(a.target)
	if err != nil {
		return err
	}
	img, err := ne.Parse(data)
	if err != nil {
		return err
	}
	raw, err := os.ReadFile(a.symbols) //nolint:gosec // G304: the symbol file the operator names
	if err != nil {
		return err
	}
	syms, err := mapsym.Parse(raw)
	if err != nil {
		return err
	}
	program := foreign.Program16{Data: map[int]map[int]string{}, Code: map[string]bool{}, DGroup: img.AutoData}
	program.String = func(segment, offset int) (string, bool) {
		if segment < 1 || segment > len(img.Segments) || offset < 0 || offset >= len(img.Segments[segment-1].Data) {
			return "", false
		}
		v, _, found := strings.Cut(string(img.Segments[segment-1].Data[offset:]), "\x00")
		return v, found
	}
	var functions []string
	for _, s := range syms {
		n, name := int(s.Segment), strings.TrimPrefix(s.Name, "_")
		if n < 1 || n > len(img.Segments) {
			continue
		}
		if img.Segments[n-1].Code {
			program.Code[name] = true
			functions = append(functions, name)
			continue
		}
		if program.Data[n] == nil {
			program.Data[n] = map[int]string{}
		}
		program.Data[n][int(s.Offset)] = name
	}
	if err := os.MkdirAll(a.out, 0o750); err != nil {
		return err
	}
	program.Declared = map[string]foreign.Declaration16{}
	for _, path := range a.headers {
		text, err := os.ReadFile(path) //nolint:gosec // G304: a header the operator names
		if err != nil {
			return err
		}
		// The drafts include it by a lower-case name, from their own folder.
		name := strings.ToLower(filepath.Base(path))
		if err := os.WriteFile(filepath.Join(a.out, name), text, 0o644); err != nil { //nolint:gosec // G306: a source file
			return err
		}
		for upper, d := range foreign.HeaderNames16(name, string(text)) {
			program.Declared[upper] = d
		}
	}
	if len(a.learn) > 0 {
		known, err := learn16(a.learn, a.out)
		if err != nil {
			return err
		}
		program.Known = &known
	}
	written, had := 0, 0
	for _, name := range functions {
		file := filepath.Base(name) + ".c"
		if a.sources != "" {
			if _, err := os.Stat(filepath.Join(a.sources, file)); err == nil {
				had++
				continue
			}
		}
		export, err := os.ReadFile(filepath.Join(a.from, file)) //nolint:gosec // G304: the export folder the operator names
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(a.out, file), []byte(program.Adopt(string(export), a.flags)), 0o644); err != nil { //nolint:gosec // G306: a source file
			return err
		}
		written++
	}
	_, _ = fmt.Fprintf(stdout, "adopt: %d drafts written, %d with a source already\n", written, had)
	return nil
}

// learn16 reads the matched sources and headers of the folders, and copies the headers beside the drafts.
func learn16(dirs []string, out string) (foreign.Known16, error) {
	texts := map[string]string{}
	for _, dir := range dirs {
		if _, err := os.Stat(dir); err != nil {
			return foreign.Known16{}, err
		}
		for _, pattern := range []string{"*.c", "*.h"} {
			paths, err := filepath.Glob(filepath.Join(dir, pattern))
			if err != nil {
				return foreign.Known16{}, err
			}
			for _, path := range paths {
				raw, err := os.ReadFile(path) //nolint:gosec // G304: a source of the folder the operator names
				if err != nil {
					return foreign.Known16{}, err
				}
				texts[filepath.Base(path)] = string(raw)
				if pattern == "*.h" {
					if err := os.WriteFile(filepath.Join(out, filepath.Base(path)), raw, 0o644); err != nil { //nolint:gosec // G306: a source file
						return foreign.Known16{}, err
					}
				}
			}
		}
	}
	return foreign.Learn16(texts), nil
}
