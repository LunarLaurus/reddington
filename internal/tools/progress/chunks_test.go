package progress

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func bigReport() Obj {
	var mods []any
	for m := 0; m < 3; m++ {
		var rows []any
		for i := 0; i < 40*m; i++ { // the first module has no function
			rows = append(rows, []any{m*1000 + i, 16, 0, fmt.Sprintf("fn_%04d", m*1000+i)})
		}
		mods = append(mods, Obj{{"name", fmt.Sprintf("u%d.cpp", m)}, {"functions", rows}})
	}
	return Obj{{"modules", mods}}
}

// Every file stays near the size asked for, and the rows joined again are the rows of the report that was not split.
func TestSplitRowsRejoinToTheRowsOfOneReport(t *testing.T) {
	whole := bigReport()
	const size = 400
	split, files := splitRows(bigReport(), "progress", size)
	value, _ := split.Get("function_files")
	names, _ := value.([]any)
	if len(files) < 3 || len(names) != len(files) {
		t.Fatalf("%d files, named %v", len(files), names)
	}
	var loaded [][]any
	for i, n := range names {
		name, _ := n.(string)
		if want := fmt.Sprintf("progress-functions-%d.json", i+1); name != want || len(files[name]) > size+len("[\n\n]\n") {
			t.Errorf("file %q of %d bytes, want %q of at most %d", name, len(files[name]), want, size)
		}
		var rows []any
		if err := json.Unmarshal([]byte(files[name]), &rows); err != nil {
			t.Fatal(err)
		}
		loaded = append(loaded, rows)
	}
	was, _ := whole.Get("modules")
	got, _ := split.Get("modules")
	for i, m := range got.([]any) {
		if _, still := m.(Obj).Get("functions"); still {
			t.Errorf("module %d still holds its rows", i)
		}
		value, _ := m.(Obj).Get("rows")
		at := value.([]any)
		file, offset, count := at[0].(int), at[1].(int), at[2].(int)
		rows := []any{}
		for ; len(rows) < count; file, offset = file+1, 0 {
			rows = append(rows, loaded[file][offset:min(len(loaded[file]), offset+count-len(rows))]...)
		}
		wantRows, _ := was.([]any)[i].(Obj).Get("functions")
		list, _ := wantRows.([]any)
		if list == nil {
			list = []any{}
		}
		gotText, _ := json.Marshal(rows)
		wantText, _ := json.Marshal(json.RawMessage(Compact(list)))
		if string(gotText) != string(wantText) {
			t.Errorf("module %d: got %s\nwant %s", i, gotText, wantText)
		}
	}
}

func TestRowFilesOfAnEarlierReportAreRemoved(t *testing.T) {
	dir := t.TempDir()
	keep := []string{"other-functions-1.json", "progress-functions-old.json"}
	for _, name := range append([]string{"progress-functions-1.json", "progress-functions-7.json"}, keep...) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(dir, "progress.json")
	if err := writeRowFiles(output, map[string]string{"progress-functions-1.json": "[]\n"}); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var left []string
	for _, e := range entries {
		left = append(left, e.Name())
	}
	if got, want := fmt.Sprint(left), "[other-functions-1.json progress-functions-1.json progress-functions-old.json]"; got != want {
		t.Errorf("left %s, want %s", got, want)
	}
	if err := writeRowFiles(output, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "progress-functions-1.json")); !os.IsNotExist(err) {
		t.Error("a report that needs no file of rows leaves one behind")
	}
}
