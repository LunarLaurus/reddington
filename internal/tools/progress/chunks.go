package progress

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// splitRows takes the function rows out of a report that is still too large to publish. The rows go, in report order,
// into files of about size bytes, and a module's rows may run into the next one. Each module gets "rows" in place of
// "functions": [the file's place in "function_files", the place of its first row in that file, how many rows]. The files
// are named after the report, STEM-functions-N.json; the returned map holds their text by name.
func splitRows(data Obj, stem string, size int) (Obj, map[string]string) {
	value, _ := data.Get("modules")
	mods, _ := value.([]any)
	var names []any
	var items []string
	files := map[string]string{}
	length := 0
	flush := func() {
		if len(items) == 0 {
			return
		}
		name := fmt.Sprintf("%s-functions-%d.json", stem, len(names)+1)
		names = append(names, name)
		files[name] = "[\n" + strings.Join(items, ",\n") + "\n]\n"
		items, length = nil, 0
	}
	for _, m := range mods {
		mod, _ := m.(Obj)
		for i := range mod {
			if mod[i].Key != "functions" {
				continue
			}
			rows, _ := mod[i].Value.([]any)
			var first, offset int
			for n, row := range rows {
				text := Compact(row)
				if length+len(text) > size {
					flush()
				}
				if n == 0 {
					first, offset = len(names), len(items)
				}
				items = append(items, text)
				length += len(text) + len(",\n")
			}
			mod[i] = KV{"rows", []any{first, offset, len(rows)}}
		}
	}
	flush()
	if len(files) == 0 {
		return data, files
	}
	return append(data, KV{"function_files", names}), files
}

// writeRowFiles writes the files of function rows beside the report and removes those an earlier, larger report left.
func writeRowFiles(output string, files map[string]string) error {
	dir, stem := filepath.Dir(output), reportStem(output)
	for name, text := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil { //nolint:gosec // G306: a file to publish
			return err
		}
	}
	ours := regexp.MustCompile("^" + regexp.QuoteMeta(stem) + `-functions-[0-9]+\.json$`)
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if _, written := files[e.Name()]; written || e.IsDir() || !ours.MatchString(e.Name()) {
			continue
		}
		if err := os.Remove(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

// reportStem is the report's file name without its extension, which its files of function rows are named after.
func reportStem(output string) string {
	return strings.TrimSuffix(filepath.Base(output), filepath.Ext(output))
}
