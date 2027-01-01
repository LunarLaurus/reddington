package progress

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/tools/headers"
)

// With a list of the project's check failures, the headline counts only what the check passes. Its basis is the one the
// project records for the main line.
func TestTheHeadlineCountsWhatTheCheckPasses(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"functions.csv": "address,end,size,kind,name\n" +
			"0x00401000,0x00401020,32,program,fn_00401000\n" +
			"0x00401100,0x00401140,64,program,fn_00401100\n" +
			"0x00401200,0x00401208,8,program,fn_00401200\n",
		// Proved inline by the gate. The one with no header, which the check does not look at, is counted; the other
		// has a header too and is counted once.
		"inline.csv":     "address,size,masked\n0x00401000,32,0\n0x00401200,8,0\n",
		"check_fail.csv": "address,file\n0x00401100,tl_00401100.cpp\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	code, err := LoadTables(dir, 0x402000, 0x402000)
	if err != nil {
		t.Fatal(err)
	}
	entries := []entry{
		{Path: "src/tl_00401000.cpp", Header: headers.Parse("// 0x00401000 MATCH flags=/O2 size=32")},
		{Path: "src/tl_00401100.cpp", Header: headers.Parse("// 0x00401100 MATCH flags=/O2 size=64")},
	}
	ghidra := []int{0x401000, 0x401100}
	p := &Project{Prefix: "tl", LibraryStart: 0x402000, LibraryEnd: 0x402000,
		Basis: map[string]string{"main": "main basis", "program": "program basis"}}
	_, s := p.MainLine(entries, ghidra, code)
	if s.Matched != 2 || s.MatchedBytes != 40 || s.ProgramBytes != 104 {
		t.Errorf("matched %d, %d of %d bytes", s.Matched, s.MatchedBytes, s.ProgramBytes)
	}
	report := p.Report(entries, ghidra, "c", "t", code, nil, nil)
	value, _ := report.Get("overall")
	if basis, _ := value.(Obj).Get("basis"); basis != "main basis" {
		t.Errorf("basis %v", basis)
	}
	value, _ = report.Get("bands")
	matched := 0
	for _, row := range value.([]any) {
		band := row.(Obj)
		hit, _ := band.Get("matched")
		matched += hit.(int)
	}
	if matched != 2 {
		t.Errorf("the bands hold %d matched", matched)
	}
}
