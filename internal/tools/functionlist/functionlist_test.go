package functionlist

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func write(t *testing.T, root, name, text string) {
	t.Helper()
	path := filepath.Join(root, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func tree(t *testing.T) string {
	t.Helper()
	src := filepath.Join(t.TempDir(), "src")
	// A function of its own that also stands in a larger file is listed from the one of its own.
	write(t, src, "zz_00401000.cpp", "// 0x00401000 MATCH flags=/O1 size=12\nint fn_00401000() { return 1; }\n")
	write(t, src, "zz_00402000.cpp", "// 0x00402000 MATCH flags=/O2 size=8\nint other() { return 1; }\n")
	write(t, src, "many.cpp", "// 0x00401000 MATCH flags=/O1 size=12\nint fn_00401000() {}\n// 0x00403000 MATCH flags=/O1 size=20\n"+
		"int fn_00403000() {}\n// 0x00404000 OPEN\n// 0x00405000 MATCH flags=-3 -O size=5\nint member() {}\n")
	write(t, src, "sub/deep_file.cpp", "   // 0x00406000   MATCH   flags=/O1   size=9   \r\nint fn_00406000() {}\r\n")
	write(t, src, "nohdr.cpp", "int nothing() {}\n")
	write(t, src, "notcpp.c", "// 0x00407000 MATCH flags=/O1 size=3\n")
	write(t, src, "odd.cpp", "// 0x00408000 MATCH flags=/O1 size=3\n// not a header\n// 0x0040900 MATCH flags=/O1 size=3\n")
	return src
}

func TestTheListHoldsTheMatchedFunctionsInAddressOrder(t *testing.T) {
	items, err := Collect(tree(t), "zz", SymbolIfInSource)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, it := range items {
		got = append(got, it.Name+" "+it.Source+" "+it.Symbol)
	}
	want := []string{
		"zz_00401000 src/zz_00401000.cpp fn_00401000",
		"zz_00402000 src/zz_00402000.cpp ",
		"many_00403000 src/many.cpp fn_00403000",
		"many_00405000 src/many.cpp ",
		"deep_file src/sub/deep_file.cpp fn_00406000",
		"odd src/odd.cpp ",
	}
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("items:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestTheSymbolRuleOfAFileWithSeveralFunctions(t *testing.T) {
	items, err := Collect(tree(t), "zz", SymbolUnlessMissingFromMulti)
	if err != nil {
		t.Fatal(err)
	}
	for _, it := range items {
		wantSymbol := it.Name != "many_00405000"
		if wantSymbol != (it.Symbol != "") {
			t.Errorf("%s: symbol %q", it.Name, it.Symbol)
		}
	}
	// odd.cpp holds one valid header, so under this rule its function keeps the symbol although its text lacks it.
	if items[len(items)-1].Symbol != "fn_00408000" {
		t.Errorf("last item = %+v", items[len(items)-1])
	}
}

func TestBuildWritesTheSameBytesAsTheScript(t *testing.T) {
	text := Build([]Item{{"a", "src/a.cpp", 0x401000, 12, "/O1", "fn_00401000"}, {"b", "src/b.cpp", 0x402000, 8, "-3", ""}})
	want := Banner + "\n" +
		"[[function]]\nname = \"a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 12\nflags = \"/O1\"\nsymbol = \"fn_00401000\"\n\n" +
		"[[function]]\nname = \"b\"\nsource = \"src/b.cpp\"\naddress = \"0x00402000\"\nsize = 8\nflags = \"-3\"\n"
	if text != want || Count(text) != 2 {
		t.Fatalf("text:\n%s", text)
	}
	if Build(nil) != Banner+"\n" {
		t.Fatalf("an empty list: %q", Build(nil))
	}
}

func TestAMatchWithoutASizeOrFlagsIsAnErrorThatNamesTheFile(t *testing.T) {
	for text, want := range map[string]string{
		"// 0x00410000 MATCH flags=/O1\n": "zz_00410000.cpp: MATCH with no size",
		"// 0x00410000 MATCH size=4\n":    "zz_00410000.cpp: MATCH with no flags",
	} {
		src := filepath.Join(t.TempDir(), "src")
		write(t, src, "zz_00410000.cpp", text)
		_, err := Collect(src, "zz", SymbolIfInSource)
		if err == nil || err.Error() != want || !IsError(err) {
			t.Errorf("%q: err = %v, want %q", text, err, want)
		}
	}
}
