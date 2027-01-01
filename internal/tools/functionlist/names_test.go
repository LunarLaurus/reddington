package functionlist

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestARenamedFunctionIsListedUnderItsGuessedName(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	write(t, src, "zz_00401000.cpp", "// 0x00401000 MATCH flags=/O1 size=12\n// fn_00401000 (src: GUESS, low)\n"+
		"int AddScore(int a) { return a; }\n")
	write(t, src, "many.cpp", "// 0x00402000 MATCH flags=/O1 size=12\n// fn_00402000 (src: EXE, high)\nvoid Reset() {}\n"+
		"// 0x00403000 MATCH flags=/O1 size=8\nvoid fn_00403000() {}\n")
	// A symbol the source states wins over the marker.
	write(t, src, "zz_00404000.cpp", "// 0x00404000 MATCH flags=/O1 size=8\n// SYMBOL: ??1Score@@UAE@XZ\n"+
		"// fn_00404000 (src: TRACE, medium)\nScore::Drop() {}\n")
	items, err := Collect(src, "zz", SymbolIfInSource)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.Name+" "+it.Symbol)
	}
	want := []string{"zz_00401000 AddScore", "many_00402000 Reset", "many_00403000 fn_00403000",
		"zz_00404000 ??1Score@@UAE@XZ"}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("items:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	write(t, src, "bad.cpp", "// 0x00405000 MATCH flags=/O1 size=8\n// fn_00405000 (src: GUESS, low)\nint x;\n")
	if _, err := Collect(src, "zz", SymbolIfInSource); !IsError(err) || !strings.Contains(err.Error(), "bad.cpp") {
		t.Fatalf("a marker with no definition under it: %v", err)
	}
}
