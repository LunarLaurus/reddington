package gate

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/pe"
)

// ImportNames names the imports a program takes by ordinal: by DLL name in lower case, then by ordinal.
type ImportNames map[string]map[uint32]string

// LoadImportDefs reads module-definition files that a project writes to name what its program imports by ordinal: a
// `LIBRARY name` line, `EXPORTS`, then one `name @ordinal` line each, one DLL a file. A file holds only what the program
// uses: an entry whose ordinal the target does not import from that DLL is an error. Where the DLL itself lies beside the
// target, each entry is checked against its export table: the ordinal must be exported, and under that name when the DLL
// names it.
func LoadImportDefs(files []string, target string) (ImportNames, error) {
	img, err := openImage(target)
	if err != nil {
		return nil, fmt.Errorf("import definitions: %w", err)
	}
	slots, err := img.Imports()
	if err != nil {
		return nil, fmt.Errorf("import definitions: %s: %w", target, err)
	}
	imported := map[string]bool{}
	for _, imp := range slots {
		imported[strings.ToLower(imp)] = true
	}
	out := ImportNames{}
	for _, file := range files {
		dll, names, err := readDef(file)
		if err != nil {
			return nil, fmt.Errorf("import definitions %s: %w", file, err)
		}
		key := strings.ToLower(dll)
		if out[key] != nil {
			return nil, fmt.Errorf("import definitions %s: %s is defined by an earlier file", file, dll)
		}
		exports, err := exportsBeside(target, dll)
		if err != nil {
			return nil, fmt.Errorf("import definitions %s: %w", file, err)
		}
		for n, name := range names {
			if !imported[fmt.Sprintf("%s!#%d", key, n)] {
				return nil, fmt.Errorf("import definitions %s: the program does not import ordinal %d of %s; the file holds only the names used", file, n, dll)
			}
			if exports == nil {
				continue
			}
			switch have, ok := exports[n]; {
			case !ok:
				return nil, fmt.Errorf("import definitions %s: the %s beside the target exports no ordinal %d", file, dll, n)
			case have != "" && have != name:
				return nil, fmt.Errorf("import definitions %s: ordinal %d is %q in the %s beside the target, not %q", file, n, have, dll, name)
			}
		}
		out[key] = names
	}
	return out, nil
}

// readDef parses one module-definition file. Anything but the lines above and comments is refused.
func readDef(file string) (string, map[uint32]string, error) {
	data, err := os.ReadFile(filepath.Clean(file))
	if err != nil {
		return "", nil, err
	}
	dll, exports := "", false
	names, taken := map[uint32]string{}, map[string]bool{}
	for i, line := range strings.Split(string(data), "\n") {
		line, _, _ = strings.Cut(line, ";")
		f := strings.Fields(line)
		bad := func(why string) (string, map[uint32]string, error) {
			return "", nil, fmt.Errorf("line %d: %s", i+1, why)
		}
		switch {
		case len(f) == 0:
		case dll == "":
			if len(f) != 2 || !strings.EqualFold(f[0], "LIBRARY") {
				return bad("the first line is `LIBRARY name`")
			}
			dll = strings.Trim(f[1], `"`)
			if filepath.Ext(dll) == "" {
				dll += ".dll"
			}
			if strings.ContainsAny(dll, `/\:`) {
				return bad("the library is a file name, not a path")
			}
		case !exports:
			if len(f) != 1 || !strings.EqualFold(f[0], "EXPORTS") {
				return bad("`EXPORTS` follows the library")
			}
			exports = true
		default:
			if len(f) < 2 || len(f) > 3 || !strings.HasPrefix(f[1], "@") || len(f) == 3 && !strings.EqualFold(f[2], "NONAME") {
				return bad("an entry is `name @ordinal`, with NONAME or nothing after it")
			}
			n, err := strconv.ParseUint(f[1][1:], 10, 16)
			if err != nil || n == 0 {
				return bad("the ordinal is a number from 1 to 65535")
			}
			if names[uint32(n)] != "" || taken[f[0]] {
				return bad("the ordinal or the name is there twice")
			}
			names[uint32(n)], taken[f[0]] = f[0], true
		}
	}
	if len(names) == 0 {
		return "", nil, errors.New("no entry")
	}
	return dll, names, nil
}

// exportsBeside reads the export table of the file named dll, whatever its case, in the target's folder; nil when there is
// no such file.
func exportsBeside(target, dll string) (map[uint32]string, error) {
	dir := filepath.Dir(target)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.EqualFold(e.Name(), dll) {
			continue
		}
		img, err := openImage(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		exports, err := img.Exports()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", e.Name(), err)
		}
		return exports, nil
	}
	return nil, nil
}

func openImage(path string) (*pe.Image, error) {
	data, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	img, err := pe.Parse(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return img, nil
}

// apply names the slots of an import table that are by ordinal and have a definition; the table itself is not changed.
func (n ImportNames) apply(slots map[uint32]string) map[uint32]string {
	if len(n) == 0 {
		return slots
	}
	out := make(map[uint32]string, len(slots))
	for at, imp := range slots {
		out[at] = imp
		dll, ordinal, ok := strings.Cut(imp, "!#")
		if !ok {
			continue
		}
		v, err := strconv.ParseUint(ordinal, 10, 32)
		if err != nil {
			continue
		}
		if name := n[strings.ToLower(dll)][uint32(v)]; name != "" {
			out[at] = dll + "!" + name
		}
	}
	return out
}
