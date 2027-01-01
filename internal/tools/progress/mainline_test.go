package progress

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/tools/headers"
)

// The map trusts starts the list does not hold: what only a call or a start-up table leads to, and catch blocks. The main
// line counts them as the program's own code does, and its bytes are the sum of the program's function sizes.
func TestTheMainLineCountsTheStartsOnlyTheTablesHold(t *testing.T) {
	dir := t.TempDir()
	table := "address,end,size,kind,name\n" +
		"0x00401000,0x00401020,32,program,fn_00401000\n" +
		"0x00401020,0x00401026,6,catch block,fn_00401020\n" +
		"0x00401030,0x00401038,8,program,fn_00401030\n" +
		"0x00401040,0x00401050,16,program,fn_00401040\n" +
		"0x00401050,0x00401060,16,rtl,fn_00401050\n" +
		"0x00401060,0x00401066,6,import thunk,fn_00401060\n"
	if err := os.WriteFile(filepath.Join(dir, "functions.csv"), []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	code, err := LoadTables(dir, 0x402000, 0x402000)
	if err != nil {
		t.Fatal(err)
	}
	p := &Project{Prefix: "tl", LibraryStart: 0x402000, LibraryEnd: 0x402000}
	var entries []entry
	for path, line := range map[string]string{
		"src/tl_00401000.cpp": "// 0x00401000 MATCH flags=/O2 size=32 behind=6",
		"src/tl_00401030.cpp": "// 0x00401030 MATCH flags=/O2 size=8",
	} {
		entries = append(entries, entry{Path: path, Header: headers.Parse(line)})
	}
	ghidra := []int{0x401000, 0x401040}

	_, s := p.MainLine(entries, ghidra, code)
	wantBytes := 32 + 6 + 8 + 16
	if s.ProgramFunctions != 4 || s.Matched != 3 || s.MatchedBytes != 46 || s.ProgramBytes != wantBytes || len(s.Problems) != 0 {
		t.Errorf("%d functions, matched %d, %d of %d bytes, problems %v", s.ProgramFunctions, s.Matched, s.MatchedBytes,
			s.ProgramBytes, s.Problems)
	}

	// The report's bands and ranges count what the headline does.
	report := p.Report(entries, ghidra, "c", "t", code, nil, nil)
	value, _ := report.Get("bands")
	total, matched := 0, 0
	for _, row := range value.([]any) {
		band := row.(Obj)
		n, _ := band.Get("total")
		hit, _ := band.Get("matched")
		total += n.(int)
		matched += hit.(int)
	}
	if total != 4 || matched != 3 {
		t.Errorf("the bands hold %d functions, %d of them matched", total, matched)
	}
	ranges, _ := report.Get("ranges")
	sum := 0
	for _, r := range ranges.([]any) {
		sum += r.([]any)[1].(int)
	}
	if sum != 46 {
		t.Errorf("the ranges hold %d matched bytes: %v", sum, ranges)
	}
}
