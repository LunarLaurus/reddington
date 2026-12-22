package gate

import (
	"context"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/x86fixture"
)

const twoHeaders = `// 0x00401000 MATCH flags=-3 size=10
int a() { return 0; }

// 0x0040100a MATCH flags=-3 size=7
int b() { return 1; }
`

func TestHeaderOrdinalFindsTheFunctionsPlaceAmongAllTheFilesHeaders(t *testing.T) {
	src := []byte("// the file\n" + twoHeaders + "// 0x00401011 OPEN flags=-3\nint c();\n")
	for addr, want := range map[uint32][2]int{0x401000: {1, 3}, 0x40100a: {2, 3}, 0x401011: {3, 3}} {
		index, total, found := HeaderOrdinal(src, addr)
		if !found || index != want[0] || total != want[1] {
			t.Errorf("HeaderOrdinal(0x%x) = %d of %d, found %v, want %d of %d", addr, index, total, found, want[0], want[1])
		}
	}
	if _, total, found := HeaderOrdinal(src, 0x500000); found || total != 3 {
		t.Errorf("an address with no header is not found, but the total is still the count of headers: %d, %v", total, found)
	}
	if _, total, found := HeaderOrdinal([]byte("int f() { return 0; }\n"), 0x401000); found || total != 0 {
		t.Errorf("a file with no header lines: total %d, found %v", total, found)
	}
}

func TestHeaderOrdinalReadsOnlyCommentLinesInTheHeaderForm(t *testing.T) {
	src := []byte("int x = 0; // 0x00401000 MATCH in a trailing comment\nconst char* s = \"// 0x00401000 MATCH\";\n" +
		"// 0x00401000 MATCH flags=-3 size=4\n")
	if index, total, found := HeaderOrdinal(src, 0x401000); !found || index != 1 || total != 1 {
		t.Fatalf("only the real header line counts: %d of %d, found %v", index, total, found)
	}
}

func objectOfThree() *object.Object {
	raw := x86fixture.OMF([]x86fixture.Func{
		{Name: "@a$qv", Code: []byte{0x90, 0xc3}}, {Name: "@b$qv", Code: []byte{0x91, 0xc3}}, {Name: "@c$qv", Code: []byte{0x92, 0xc3}},
	})
	obj, err := parseObject("omf", raw)
	if err != nil {
		panic(err)
	}
	return obj
}

func TestSelectTakesTheNthFunctionWhenNoSymbolIsDeclaredAndTheCountsAgree(t *testing.T) {
	f, err := Select(objectOfThree(), Function{Name: "mod_00401002", Ordinal: 2, Total: 3})
	if err != nil || f.Bytes[0] != 0x91 {
		t.Fatalf("Select = %+v, %v, want the second function", f, err)
	}
}

func TestSelectDoesNotGuessWhenTheCountsDisagree(t *testing.T) {
	_, err := Select(objectOfThree(), Function{Name: "mod_00401002", Ordinal: 2, Total: 4})
	if err == nil || !strings.Contains(err.Error(), "4 function headers") || !strings.Contains(err.Error(), "3 functions") {
		t.Fatalf("want a refusal that names both counts, got %v", err)
	}
}

func TestSelectNeverUsesTheOrdinalForADeclaredSymbolThatIsMissing(t *testing.T) {
	if _, err := Select(objectOfThree(), Function{Name: "n", Symbol: "@nowhere$qv", Ordinal: 2, Total: 3}); err == nil {
		t.Fatal("a symbol that was declared and is not there must stay an error, not become a guess by position")
	}
}

func TestSelectLeavesAnUnknownPositionAlone(t *testing.T) {
	if _, err := Select(objectOfThree(), Function{Name: "mod_00401002"}); err == nil {
		t.Fatal("with no ordinal, three functions and no symbol is still ambiguous")
	}
}

func TestCheckPairsAnEntryWithNoSymbolToItsHeadersFunction(t *testing.T) {
	second := []byte{0x55, 0x8b, 0xec, 0x33, 0xc0, 0x5d, 0xc3}
	cfg := workspace(t, append(append([]byte(nil), body...), second...), twoHeaders)
	cfg.Function = Function{Name: "mod_0040100a", Source: "f.cpp", Address: 0x40100a, Size: len(second), Flags: "-3"}
	raw := x86fixture.OMF([]x86fixture.Func{{Name: "@a$qv", Code: body}, {Name: "@b$qv", Code: second}})
	v, err := Check(context.Background(), cfg, &stubRunner{object: raw})
	if err != nil || !v.Same {
		t.Fatalf("verdict = %+v, err = %v", v, err)
	}
	if err := os.WriteFile("f.cpp", []byte(twoHeaders), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Function = Function{Name: "mod_00401000", Source: "f.cpp", Address: 0x401000, Size: len(body), Flags: "-3"}
	if v, err = Check(context.Background(), cfg, &stubRunner{object: raw}); err != nil || !v.Same {
		t.Fatalf("first function: verdict = %+v, err = %v", v, err)
	}
}
