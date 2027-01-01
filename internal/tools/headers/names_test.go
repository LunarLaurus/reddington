package headers

import (
	"strings"
	"testing"
)

const plain = "// 0x00401000 MATCH flags=/O2 size=12\n" +
	"extern int fn_00402000(int);\n\n" +
	"// fn_00401000 calls itself\n" +
	"int __stdcall\n" +
	"fn_00401000(int a)\n" +
	"{\n    const char* s = \"fn_00401000\";\n    return a ? fn_00401000(a - 1) : fn_00402000(a);\n}\n"

func TestARenamedFunctionKeepsItsAddressNameInAMarkerAboveTheDefinition(t *testing.T) {
	name := Name{VA: 0x401000, Name: "AddScore", Source: "GUESS", Confidence: "low"}
	got, err := Rename(plain, name)
	if err != nil {
		t.Fatal(err)
	}
	want := "// 0x00401000 MATCH flags=/O2 size=12\n" +
		"extern int fn_00402000(int);\n\n" +
		"// fn_00401000 calls itself\n" +
		"// fn_00401000 (src: GUESS, low)\n" +
		"int __stdcall\n" +
		"AddScore(int a)\n" +
		"{\n    const char* s = \"fn_00401000\";\n    return a ? AddScore(a - 1) : fn_00402000(a);\n}\n"
	if got != want {
		t.Fatalf("got:\n%s\nwant:\n%s", got, want)
	}
	names, err := Names(got)
	if err != nil || len(names) != 1 || names[0] != name {
		t.Fatalf("names %+v, %v", names, err)
	}
	if Parse(name.Marker()) != nil {
		t.Fatal("a marker must not read as a header line")
	}
	// A better name replaces the guess; one marker stays.
	better := Name{VA: 0x401000, Name: "AddPoints", Source: "EXE", Confidence: "high"}
	again, err := Rename(got, better)
	if err != nil || strings.Contains(again, "AddScore") || strings.Count(again, "(src: ") != 1 ||
		!strings.Contains(again, "// fn_00401000 (src: EXE, high)\nint __stdcall\nAddPoints(") {
		t.Fatalf("%v:\n%s", err, again)
	}
	// A source used to draft another function is named by its address again.
	back, err := Unname(again)
	if err != nil || back != plain {
		t.Fatalf("%v:\n%s", err, back)
	}
}

func TestRenameOfAMemberAndOfASourceWithoutItsMarkerAndWithCRLF(t *testing.T) {
	name := Name{VA: 0x401000, Name: "Reset", Source: "TRACE", Confidence: "medium"}
	member := "// 0x00401000 MATCH flags=/O2 size=3\r\nstruct C { void fn_00401000(); };\r\n__declspec(dllexport) void C::fn_00401000()\r\n{\r\n}\r\n"
	got, err := Rename(member, name)
	want := "// 0x00401000 MATCH flags=/O2 size=3\r\nstruct C { void Reset(); };\r\n// fn_00401000 (src: TRACE, medium)\r\n" +
		"__declspec(dllexport) void C::Reset()\r\n{\r\n}\r\n"
	if err != nil || got != want {
		t.Fatalf("%v: %q", err, got)
	}
	if n, ok, err := NameOf(got, 0x401000); err != nil || !ok || n.Name != "Reset" {
		t.Fatalf("%+v %v %v", n, ok, err)
	}
	// A rewrite that dropped the comment gets it back.
	dropped := strings.Replace(got, "// fn_00401000 (src: TRACE, medium)\r\n", "", 1)
	if got, err = Rename(dropped, name); err != nil || got != want {
		t.Fatalf("%v: %q", err, got)
	}
}

func TestASymbolLineFollowsTheName(t *testing.T) {
	text := "// 0x00401000 MATCH flags=/O2 size=3\n// SYMBOL: fn_00401000\n\n// 0x00401020 MATCH flags=/O2 size=3\n" +
		"// SYMBOL: fn_00401000|cleanup:0\nvoid fn_00401000() {}\n"
	got, err := Rename(text, Name{VA: 0x401000, Name: "Open", Source: "GUESS", Confidence: "low"})
	if err != nil || !strings.Contains(got, "// SYMBOL: Open\n") || !strings.Contains(got, "// SYMBOL: Open|cleanup:0\n") {
		t.Fatalf("%v:\n%s", err, got)
	}
	if back, err := Unname(got); err != nil || back != text {
		t.Fatalf("%v:\n%s", err, back)
	}
	for symbol, want := range map[string]string{
		"@fn_00401000$qv": "@Open$qv", "_fn_00401000": "_Open", "?fn_00401000@@YAXXZ": "?Open@@YAXXZ", "other": "other",
	} {
		if got := ReplaceName(symbol, "fn_00401000", "Open"); got != want {
			t.Errorf("%s: %s", symbol, got)
		}
	}
}

func TestWhatCannotBeNamed(t *testing.T) {
	good := Name{VA: 0x401000, Name: "AddScore", Source: "GUESS", Confidence: "low"}
	for what, text := range map[string]string{
		"no definition":   "int fn_00401000(int);\n",
		"two definitions": "void fn_00401000() {}\nvoid fn_00401000(int) {}\n",
		"name in use":     "void AddScore();\nvoid fn_00401000() { AddScore(); }\n",
		"another name":    "void other() {}\n",
	} {
		if got, err := Rename(text, good); err == nil {
			t.Errorf("%s: accepted: %q", what, got)
		}
	}
	for _, name := range []string{"", "1x", "a b", "a::b", "int", "fn_1", "g_x", "Copy00401000"} {
		if CheckName(name) == nil {
			t.Errorf("CheckName(%q) accepted", name)
		}
	}
	for _, name := range []string{"AddFeedback", "DeadFace", "Read2Bytes"} {
		if err := CheckName(name); err != nil {
			t.Errorf("CheckName(%q): %v", name, err)
		}
	}
	for _, n := range []Name{{VA: 1, Name: "A", Source: "MAP", Confidence: "low"}, {VA: 1, Name: "A", Source: "GUESS", Confidence: "sure"}} {
		if n.Check() == nil {
			t.Errorf("%+v accepted", n)
		}
	}
	for _, text := range []string{
		"// fn_00401000 (src: GUESS, low)\n\nvoid A() {}\n",
		"// fn_00401000 (src: GUESS, low)\nint x;\n",
		"// fn_00401000 (src: GUESS, low)\nvoid A() {}\n// fn_00401000 (src: GUESS, low)\nvoid B() {}\n",
	} {
		if _, err := Names(text); err == nil {
			t.Errorf("accepted: %q", text)
		}
	}
	// Only a whole marker line is a marker.
	if names, err := Names("// see fn_00401000 (src: GUESS, low) above\nvoid A() {}\n"); err != nil || len(names) != 0 {
		t.Errorf("%+v %v", names, err)
	}
}
