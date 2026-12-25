package headers

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseReadsStateFlagsAndSize(t *testing.T) {
	cases := map[string]*Header{
		"// 0x00401000 MATCH flags=/O1 size=12":       {VA: 0x401000, State: "MATCH", Flags: "/O1", Size: 12, HasSize: true},
		"  //  0x0040A000   OPEN  ":                   {VA: 0x40a000, State: "OPEN"},
		"// 0x00401000 MATCH flags=-3 -O size=5 ":     {VA: 0x401000, State: "MATCH", Flags: "-3 -O", Size: 5, HasSize: true},
		"// 0x00401000 MATCH size=5":                  {VA: 0x401000, State: "MATCH", Size: 5, HasSize: true},
		"// 0x00401000 MATCH flags= size=5":           {VA: 0x401000, State: "MATCH", Size: 5, HasSize: true},
		"// 0x0040900 MATCH flags=/O1 size=3":         nil,
		"// 0x00401000 MATCHED":                       nil,
		"int x; // 0x00401000 MATCH flags=/O1 size=3": nil,
		"": nil,
	}
	for line, want := range cases {
		if got := Parse(line); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %+v, want %+v", line, got, want)
		}
	}
}

func TestLinesSplitsLikePythonDoes(t *testing.T) {
	got := Lines("a\r\nb\rc\x0bd\x0ce" + string(rune(0x2028)) + "f\n\ng\n")
	want := []string{"a", "b", "c", "d", "e", "f", "", "g"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("lines = %q", got)
	}
	if got := Lines("no end"); !reflect.DeepEqual(got, []string{"no end"}) || Lines("") != nil {
		t.Fatalf("lines = %q", got)
	}
}

func TestAFileOfOneFunctionIsNamedByItsAddressInCOrCppAndAnyCase(t *testing.T) {
	for name, want := range map[string]bool{"zz_00401000.c": true, "zz_00401000.cpp": true, "ZZ_0040100A.C": true, "xzz_00401000.CPP": true,
		"zz_00401000.h": false, "zz_0040100.c": false, "zz_00401000.cc": false} {
		if _, ok := FileVA("zz", name); ok != want {
			t.Errorf("FileVA(%q) = %v, want %v", name, ok, want)
		}
	}
	for name, want := range map[string]bool{"a.c": true, "a.cpp": true, "a.C": true, "a.CPP": true, "a.h": false, "a.cc": false, "c": false} {
		if IsSource(name) != want {
			t.Errorf("IsSource(%q) = %v, want %v", name, !want, want)
		}
	}
}

func TestParseSegmentedReadsTheHeaderLinesOfA16BitProgram(t *testing.T) {
	cases := map[string]*SegHeader{
		"// 1:552a MATCH flags=/AM /G2 /Ox /Gs size=6": {Address: "1:552a", Segment: 1, Offset: 0x552a, State: "MATCH", Flags: "/AM /G2 /Ox /Gs", Size: 6, HasSize: true},
		"// 10:00A OPEN flags=/AM":                     {Address: "10:00A", Segment: 10, Offset: 0xa, State: "OPEN", Flags: "/AM"},
		"//  2:a266  OPEN  ":                           {Address: "2:a266", Segment: 2, Offset: 0xa266, State: "OPEN"},
		"// 0x00401000 MATCH flags=/O1 size=12":        nil,
		"// 1:552a MATCHED":                            nil,
		"// 12345:0 MATCH":                             nil,
	}
	for line, want := range cases {
		if got := ParseSegmented(line); !reflect.DeepEqual(got, want) {
			t.Errorf("%q: got %+v, want %+v", line, got, want)
		}
	}
}

func TestScanGivesAFileWithoutAHeaderOneEntryAndDropSupersededKeepsTheLargerFile(t *testing.T) {
	src := t.TempDir()
	put := func(name, text string) {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(src, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(src, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	put("zz_00401000.cpp", "// 0x00401000 MATCH flags=/O1 size=12\n")
	put("many.cpp", "// 0x00401000 MATCH flags=/O1 size=12\n// 0x00402000 MATCH flags=/O1 size=8\n")
	put("none.cpp", "int x;\n")
	put("note.txt", "// 0x00403000 MATCH flags=/O1 size=8\n")
	entries, err := Scan(src)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 4 || entries[2].Header != nil || filepath.Base(entries[2].Path) != "none.cpp" {
		t.Fatalf("entries = %+v", entries)
	}
	kept, old := DropSuperseded("zz", entries)
	if len(old) != 1 || filepath.Base(old[0].Path) != "zz_00401000.cpp" || len(kept) != 3 {
		t.Fatalf("kept %d, old %+v", len(kept), old)
	}
	if va, ok := FileVA("zz", "zz_00401000.cpp"); !ok || va != 0x401000 {
		t.Fatalf("FileVA = %x, %v", va, ok)
	}
	if _, ok := FileVA("zz", "many.cpp"); ok {
		t.Fatal("many.cpp has an address in its name")
	}
}
