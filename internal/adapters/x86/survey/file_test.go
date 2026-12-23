package survey

import (
	"bytes"
	"strings"
	"testing"
)

func TestTheModuleFileIsTheSameEveryTime(t *testing.T) {
	dir := gameFolder(t)
	var out [2][]byte
	for i := range out {
		mods, err := Read(dir, "GAME.EXE")
		if err != nil {
			t.Fatal(err)
		}
		b, err := Merge(nil, "GAME.EXE", mods).Marshal()
		if err != nil {
			t.Fatal(err)
		}
		out[i] = b
	}
	if !bytes.Equal(out[0], out[1]) {
		t.Fatalf("two surveys of one folder differ:\n%s\n---\n%s", out[0], out[1])
	}
	text := string(out[0])
	for _, want := range []string{`target = 'GAME.EXE'`, `file = 'HEAP.DLL'`, `kind = 'third-party'`, `confirmed = false`,
		`uses = ['ENGINE.DLL']`} {
		if !strings.Contains(text, want) {
			t.Errorf("the file lacks %s:\n%s", want, text)
		}
	}
}

func TestAConfirmedKindAndThePersonsFieldsSurviveASurvey(t *testing.T) {
	mods, err := Read(gameFolder(t), "GAME.EXE")
	if err != nil {
		t.Fatal(err)
	}
	first := Merge(nil, "GAME.EXE", mods)
	for i := range first.Modules {
		m := &first.Modules[i]
		switch m.File {
		case "TOOL.EXE":
			m.Kind, m.Confirmed = KindGame, true
		case "GAME.EXE":
			m.Compiler, m.Tables, m.Sources = "msvc-5.0-sp3", "tables", "src/gm_*.cpp"
			m.Library = []Range{{Start: "0x00401000", End: "0x00401010", Name: "the C library", Basis: "a test"}}
			m.Gate = "tables/gate.csv"
		}
	}
	b, err := first.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	read, err := Unmarshal(b)
	if err != nil {
		t.Fatal(err)
	}
	again := Merge(read, "GAME.EXE", mods)
	got := map[string]Entry{}
	for _, e := range again.Modules {
		got[e.File] = e
	}
	if e := got["TOOL.EXE"]; e.Kind != KindGame || !e.Confirmed || !strings.Contains(e.Why, "confirmed") {
		t.Errorf("TOOL.EXE: %+v; a confirmed kind must stay", e)
	}
	if e := got["GAME.EXE"]; e.Compiler != "msvc-5.0-sp3" || e.Tables != "tables" || e.Sources != "src/gm_*.cpp" ||
		len(e.Library) != 1 || e.Library[0].End != "0x00401010" || e.Gate != "tables/gate.csv" {
		t.Errorf("GAME.EXE lost what a person wrote: %+v", e)
	}
	if e := got["HEAP.DLL"]; e.Confirmed || e.Kind != KindThirdParty {
		t.Errorf("HEAP.DLL: %+v", e)
	}
}

func TestAModuleNoLongerInTheFolderIsDropped(t *testing.T) {
	mods, err := Read(gameFolder(t), "GAME.EXE")
	if err != nil {
		t.Fatal(err)
	}
	old := Merge(nil, "GAME.EXE", mods)
	old.Modules = append(old.Modules, Entry{File: "GONE.DLL", Kind: KindGame, Confirmed: true})
	if f := Merge(&old, "GAME.EXE", mods); len(f.Modules) != len(mods) || len(f.Dropped) != 1 || f.Dropped[0] != "GONE.DLL" {
		t.Fatalf("modules %d (want %d), dropped %v", len(f.Modules), len(mods), f.Dropped)
	}
}
