package functionlist

import (
	"path/filepath"
	"strings"
	"testing"
)

// The OPEN list takes a size from the tables when the header gives none, leaves out what still has no size or no
// switches, and takes a symbol named under a header, in either spelling, for that header's function only.
func TestTheOpenListTakesSizesAndGivenSymbols(t *testing.T) {
	src := filepath.Join(t.TempDir(), "src")
	write(t, src, "a.cpp", "// 0x00401000 OPEN flags=/O1 size=12\n// SYMBOL: ?first@@YAXXZ\nvoid f() {}\n"+
		"// 0x00402000 OPEN flags=/O1\n// symbol=_second\nvoid g() {}\n")
	write(t, src, "b.cpp", "// 0x00403000 OPEN flags=/O1\nvoid h() {}\n")
	write(t, src, "c.cpp", "// 0x00404000 OPEN size=4\nvoid i() {}\n")
	items, err := CollectOpen(src, "zz", SymbolIfInSource, map[uint32]int{0x402000: 7})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.Name+" "+it.Symbol)
	}
	want := "a_00401000 ?first@@YAXXZ\na_00402000 _second"
	if strings.Join(got, "\n") != want {
		t.Fatalf("items:\n%s\nwant:\n%s", strings.Join(got, "\n"), want)
	}
	if items[1].Size != 7 {
		t.Errorf("size from the tables: %d", items[1].Size)
	}
}
