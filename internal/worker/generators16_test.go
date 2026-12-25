package worker

import (
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/config"
	"reddington/internal/protocol"
)

const openList16 = "[[function]]\nname = \"Foo\"\nsource = \"src/simantw/Foo.c\"\naddress = \"1:552a\"\ngap = 32\nsymbol = \"_Foo\"\n"

func TestTheFlagsGeneratorVariesAnMSCHeadersOwnSwitches(t *testing.T) {
	path, sum := listFile(t, openList16)
	cfg := &config.Config{}
	cfg.Toolchain.CompilerID = "msc-7.0"
	base := map[string][]byte{"src/simantw/Foo.c": []byte("// 1:552a OPEN flags=/AM /G2 /Ox /Gs\nint Foo(void);\n")}
	gen, err := newGenerator("flags", base, cfg, Options{Function: "Foo", FunctionsFile: path, OpenList: true,
		served: protocol.RunData{Open: sum}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) != 6 || got[0].Name != "flags:/AM /G2 /Os /Gs" {
		t.Fatalf("candidates %d, err %v, first %v", len(got), err, got)
	}
}

func TestTheSeedsGeneratorSaysItReadsOnly32BitPrograms(t *testing.T) {
	base, cfg, opts := seedsFixture(t, "")
	prog := x86fixture.NE([]x86fixture.NESegment{{Code: true, Data: make([]byte, 0x40)}}, nil, nil, nil)
	if err := os.WriteFile(opts.Target, prog, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := newGenerator("seeds", base, cfg, opts)
	if err == nil || !strings.Contains(err.Error(), "16-bit") {
		t.Fatalf("err = %v, want one that says the seeds generator does not read a 16-bit program", err)
	}
}

func TestTheFlagsGeneratorRefusesAnMSCHeaderWithNoSwitchesAndNoMatchedSets(t *testing.T) {
	path, sum := listFile(t, openList16)
	cfg := &config.Config{}
	cfg.Toolchain.CompilerID = "msc-7.0"
	base := map[string][]byte{"src/simantw/Foo.c": []byte("// 1:552a OPEN\nint Foo(void);\n")}
	// No matched list and no starting switches for the family: there is nothing to start from, and the error says so.
	_, err := newGenerator("flags", base, cfg, Options{Function: "Foo", FunctionsFile: path, OpenList: true,
		served: protocol.RunData{Open: sum}})
	if err == nil || !strings.Contains(err.Error(), "no flags=") {
		t.Fatalf("err = %v, want one that says the header has no flags=", err)
	}
}

func TestTheFlagsGeneratorStartsAnMSCHeaderWithNoSwitchesFromTheMatchedSets(t *testing.T) {
	path, sum := listFile(t, openList16)
	matched := "[[function]]\nname = \"Done\"\nsource = \"src/simantw/Done.c\"\naddress = \"1:0000\"\nsize = 4\nflags = \"/AM /G2 /Ox /Gs\"\n"
	matchedPath, matchedSum := listFile(t, matched)
	cfg := &config.Config{}
	cfg.Work.Functions = matchedPath
	cfg.Toolchain.CompilerID = "msc-7.0"
	base := map[string][]byte{"src/simantw/Foo.c": []byte("// 1:552a OPEN\nint Foo(void);\n")}
	gen, err := newGenerator("flags", base, cfg, Options{Function: "Foo", FunctionsFile: path, OpenList: true,
		served: protocol.RunData{Open: sum, Functions: matchedSum}})
	if err != nil {
		t.Fatal(err)
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) != 1 || got[0].Name != "flags:/AM /G2 /Ox /Gs" {
		t.Fatalf("candidates %v, err %v", got, err)
	}
}
