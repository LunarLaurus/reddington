package progress

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/tools/scores"
)

// source writes one source file of a project under dir and returns its path.
func source(t *testing.T, dir, name, text string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Every function of a program is in exactly one state, and the counts add up to the functions.
func TestEveryFunctionHasOneStateAndTheyAddUp(t *testing.T) {
	dir := t.TempDir()
	texts := map[string]string{
		"matched.c":  "// 0x00401000 MATCH flags=/O2 size=8 behind=4\n",
		"partial.c":  "// 0x00401010 OPEN flags=/O2 size=8\r\n// STAND-IN: a type\r\n",
		"stale.c":    "// 0x00401020 OPEN flags=/O2 size=8\n",
		"stub.c":     "// 0x00401030 STUB\n",
		"signed.asm": "; 0x00401040 MATCH size=8\n",
		"stated.asm": "; 0x00401050 MATCH size=8\n",
	}
	paths := map[string]string{}
	for name, text := range texts {
		paths[name] = source(t, dir, name, text)
	}
	claims := []claim{
		{"0x00401000", "MATCH", paths["matched.c"], false},
		{"0x00401010", "OPEN", paths["partial.c"], false},
		{"0x00401020", "OPEN", paths["stale.c"], false},
		{"0x00401030", "STUB", paths["stub.c"], false},
		{"0x00401040", "MATCH", paths["signed.asm"], true},
		{"0x00401050", "MATCH", paths["stated.asm"], true},
	}
	hash := func(name string) string { return scores.SourceHash([]byte(texts[name])) }
	book := scoreBook{
		rows: map[string]scores.Row{
			scores.Key("G.EXE", "0x00401010"): {Distance: gate.Distance{Order: 1, Inserted: 1, RegsLocal: 1}, SourceHash: hash("partial.c")},
			scores.Key("G.EXE", "0x00401020"): {Distance: gate.Distance{Size: 7}, SourceHash: "of another text"},
		},
		signs: map[string]scores.Sign{scores.Key("G.EXE", "0x00401040"): {Signed: true, SourceHash: hash("signed.asm")}},
	}
	all, err := book.standings("G.EXE", claims)
	if err != nil {
		t.Fatal(err)
	}
	var starts []string
	for _, a := range []int{0x401000, 0x401010, 0x401020, 0x401030, 0x401040, 0x401050, 0x401060} {
		starts = append(starts, scores.Key("G.EXE", "0x"+hex8(a)))
	}
	got := fmt.Sprint(tally(all, starts))
	want := "[{functions 7} {matched 1} {partial 1} {open_unscored 2} {stub 1} {asm_signed 1} {asm_stated 1} " +
		"{not_attempted 1} {types_unknown 1}]"
	if got != want {
		t.Errorf("tally\n got %s\nwant %s", got, want)
	}
	if s := all[scores.Key("g.exe", "0x401010")]; s.score != 105 || len(s.lanes) != 4 || s.subs[0] != 1 || s.kind != kindPartial || !s.types {
		t.Errorf("partial: %+v", s)
	}
	if got := fmt.Sprint(tally(all, nil)); got[:len("[{functions <nil>}")] != "[{functions <nil>}" {
		t.Errorf("with no starts the functions are not known: %s", got)
	}
}
