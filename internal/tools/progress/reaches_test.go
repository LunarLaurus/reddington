package progress

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/tools/headers"
)

func TestAMatchReachesTheCatchBlockItsHeaderHolds(t *testing.T) {
	c := Function{VA: 0x401020, Size: 6, Caught: true}
	for line, want := range map[string]bool{
		"// 0x00401000 MATCH flags=/O2 size=32 behind=6":  true,
		"// 0x00401000 MATCH behind=16 flags=/O2 size=32": true,
		"// 0x00401000 MATCH flags=/O2 size=38":           true,
		"// 0x00401000 MATCH flags=/O2 size=32 behind=5":  false,
		"// 0x00401000 MATCH flags=/O2 size=32":           false,
		"// 0x00401020 MATCH flags=/O2 size=6":            false,
	} {
		h := headers.Parse(line)
		if h == nil {
			t.Fatalf("%s: not read as a header", line)
		}
		if got := reaches(h, c); got != want {
			t.Errorf("%s: reaches %v, want %v", line, got, want)
		}
	}
}

// A catch block is the program's own code wherever the run-time library's bounds lie, and its bytes are counted once
// whether the header's behind= or its size holds them.
func TestACatchBlockIsCountedOnceAsTheProgramsOwn(t *testing.T) {
	dir := t.TempDir()
	table := "address,end,size,kind,name\n" +
		"0x00401000,0x00401020,32,program,fn_00401000\n" +
		"0x00401020,0x00401026,6,catch block,fn_00401020\n"
	if err := os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	code, err := LoadTables(dir, 0x401010, 0x401018)
	if err != nil {
		t.Fatal(err)
	}
	p := &Project{Prefix: "tl", LibraryStart: 0x402000, LibraryEnd: 0x403000}
	for _, line := range []string{
		"// 0x00401000 MATCH flags=/O2 size=32 behind=6",
		"// 0x00401000 MATCH flags=/O2 size=38",
	} {
		s := p.summarise([]entry{{Path: "src/tl_00401000.cpp", Header: headers.Parse(line)}}, nil, p.LibraryStart, code)
		if s.Matched != 2 || s.MatchedBytes != 38 || s.ProgramBytes != 38 || len(s.Problems) != 0 {
			t.Errorf("%s: matched %d, %d of %d bytes, problems %v", line, s.Matched, s.MatchedBytes, s.ProgramBytes, s.Problems)
		}
	}
}
