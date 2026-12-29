package scores

import (
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/gate"
)

func TestARunReplacesItsOwnRowsAndKeepsTheOthers(t *testing.T) {
	path := filepath.Join(t.TempDir(), "tables", "scores.csv")
	first := []Row{
		{Program: "A.EXE", Address: "0x00401000", Distance: gate.Distance{Order: 1, Inserted: 1}, SourceHash: "x"},
		{Program: "A.EXE", Address: "0x00401010", Distance: gate.Distance{RegsEval: 1}, SourceHash: "y"},
		{Program: "B.EXE", Address: "1:552a", Distance: gate.Distance{Bytes: 1, AlignedBytes: 1, Bases: 1}, SourceHash: "z"},
	}
	if err := Update(path, nil, first); err != nil {
		t.Fatal(err)
	}
	// The second run looked at both functions of A.EXE and could score only one.
	looked := []string{Key("A.EXE", "0x401000"), Key("a.exe", "0x00401010")}
	if err := Update(path, looked, []Row{{Program: "A.EXE", Address: "0x00401000", SourceHash: "w"}}); err != nil {
		t.Fatal(err)
	}
	got, err := Read(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[Key("A.EXE", "0x00401000")].SourceHash != "w" || got[Key("B.EXE", "1:552A")] != first[2] {
		t.Errorf("table %+v", got)
	}
}

func TestLineEndsDoNotChangeTheSourceHash(t *testing.T) {
	if SourceHash([]byte("a\r\nb\r\n")) != SourceHash([]byte("a\nb\n")) || SourceHash([]byte("a")) == SourceHash([]byte("b")) {
		t.Error("source hash")
	}
}

func TestAMissingTableIsEmptyAndAWrongOneIsAnError(t *testing.T) {
	if got, err := Read(filepath.Join(t.TempDir(), "none.csv")); err != nil || len(got) != 0 {
		t.Errorf("missing: %v %v", got, err)
	}
	path := filepath.Join(t.TempDir(), "asm.csv")
	if err := UpdateSigns(path, nil, []Sign{{Program: "A.EXE", Address: "1:0010", Signed: true, SourceHash: "h"}}); err != nil {
		t.Fatal(err)
	}
	if signs, err := ReadSigns(path); err != nil || !signs[Key("a.exe", "1:10")].Signed {
		t.Errorf("signs: %v %v", signs, err)
	}
	if _, err := Read(path); err == nil {
		t.Error("a table with another first line was read")
	}
}
