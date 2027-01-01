package progress

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/tools/headers"
)

// Both headline percentages use the program's own part of the code map: its functions and their summed sizes. Run-time
// library, import thunk and class library rows are left out, and so is the space between functions.
func TestTheHeadlineIsTheProgramsOwnPart(t *testing.T) {
	dir := t.TempDir()
	table := "address,end,size,kind,name\n" +
		"0x00401000,0x00401020,32,program,fn_00401000\n" +
		"0x00401100,0x00401140,64,mfc,CWnd_Foo\n" +
		"0x00401200,0x00401208,8,program,fn_00401200\n" +
		"0x00401210,0x00401220,16,program,fn_00401210\n" +
		"0x00401300,0x00401310,16,rtl,fn_00401300\n" +
		"0x00401400,0x00401406,6,import thunk,fn_00401400\n"
	if err := os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	// fn_00401200 is inline and proved by the gate: matched, with no header of its own.
	if err := os.WriteFile(filepath.Join(dir, "inline.csv"), []byte("address,size,masked\n0x00401200,8,0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, err := LoadTables(dir, 0x402000, 0x402000)
	if err != nil {
		t.Fatal(err)
	}
	var entries []entry
	for path, line := range map[string]string{
		"src/tl_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=32",
		"src/tl_00401100.cpp": "// 0x00401100 MATCH flags=/O2 size=64",
		// Too short for its function, so open in the headline and in the bands.
		"src/tl_00401210.cpp": "// 0x00401210 MATCH flags=/O2 size=4",
	} {
		entries = append(entries, entry{Path: path, Header: headers.Parse(line)})
	}
	ghidra := []int{0x401000, 0x401100, 0x401200, 0x401210, 0x401300, 0x401400}
	for _, union := range []bool{false, true} {
		p := &Project{Prefix: "tl", LibraryStart: 0x402000, LibraryEnd: 0x402000, UnionMainLine: union}
		_, s := p.MainLine(entries, ghidra, code)
		if s.ProgramFunctions != 3 || s.Matched != 2 || s.MatchedBytes != 40 || s.ProgramBytes != 56 {
			t.Errorf("union %v: %d functions, matched %d, %d of %d bytes (%v percent), problems %v", union,
				s.ProgramFunctions, s.Matched, s.MatchedBytes, s.ProgramBytes, s.Percent, s.Problems)
		}
		// The report's bands and ranges count what the headline does.
		report := p.Report(entries, ghidra, "c", "t", code, nil, nil)
		value, _ := report.Get("bands")
		functions, bytes, matched := 0, 0, 0
		for _, row := range value.([]any) {
			band := row.(Obj)
			n, _ := band.Get("total")
			b, _ := band.Get("bytes_total")
			hit, _ := band.Get("matched")
			functions, bytes, matched = functions+n.(int), bytes+b.(int), matched+hit.(int)
		}
		if functions != 3 || bytes != 56 || matched != 2 {
			t.Errorf("union %v: the bands hold %d functions of %d bytes, %d matched", union, functions, bytes, matched)
		}
	}
}
