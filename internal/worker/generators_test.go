package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
)

const listText = "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\nsize = 6\nflags = \"-3\"\n"

func listFile(t *testing.T, text string) (path, sum string) {
	t.Helper()
	path = filepath.Join(t.TempDir(), "functions.toml")
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	s := sha256.Sum256([]byte(text))
	return path, hex.EncodeToString(s[:])
}

func flagsBase() map[string][]byte {
	return map[string][]byte{"src/ww_1.cpp": []byte("// 0x00401000 OPEN\nvoid f();\n"), "src/other.cpp": []byte("int g;\n")}
}

func TestTheFlagsGeneratorIsBuiltFromTheFunctionList(t *testing.T) {
	path, sum := listFile(t, listText)
	cfg := &config.Config{}
	cfg.Work.FunctionsSHA256 = sum
	gen, err := newGenerator("flags", flagsBase(), cfg, Options{Function: "ww_1", FunctionsFile: path})
	if err != nil {
		t.Fatal(err)
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) != 6 || got[0].Name != "flags:-3" || got[0].Kind != "flags" {
		t.Fatalf("candidates %v, err %v", len(got), err)
	}
}

func TestTheFlagsGeneratorRefusesAWrongListOrFunction(t *testing.T) {
	path, sum := listFile(t, listText)
	cfg := &config.Config{}
	cfg.Work.FunctionsSHA256 = sum
	cases := map[string]struct {
		cfg  *config.Config
		opts Options
		want string
	}{
		"no list":     {cfg, Options{Function: "ww_1"}, "function list"},
		"no function": {cfg, Options{FunctionsFile: path}, "function"},
		"unknown":     {cfg, Options{Function: "nope", FunctionsFile: path}, "nope"},
		"wrong pin": {func() *config.Config {
			c := &config.Config{}
			c.Work.FunctionsSHA256 = strings.Repeat("0", 64)
			return c
		}(), Options{Function: "ww_1", FunctionsFile: path}, "pinned SHA-256"},
		"missing list":   {cfg, Options{Function: "ww_1", FunctionsFile: filepath.Join(t.TempDir(), "gone.toml")}, "function list"},
		"source missing": {cfg, Options{Function: "ww_1", FunctionsFile: path}, "base tree"},
	}
	for name, c := range cases {
		base := flagsBase()
		if name == "source missing" {
			delete(base, "src/ww_1.cpp")
		}
		if _, err := newGenerator("flags", base, c.cfg, c.opts); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want it to mention %q", name, err, c.want)
		}
	}
}

func TestOtherGeneratorsStillComeFromTheBodyHarvestAdapter(t *testing.T) {
	gen, err := newGenerator("permute", flagsBase(), &config.Config{}, Options{})
	if err != nil || gen.Kind() != "permute" {
		t.Fatalf("permute: %v, %v", gen, err)
	}
	if _, err := newGenerator("nonsense", flagsBase(), &config.Config{}, Options{}); err == nil {
		t.Fatal("an unknown generator was built")
	}
}

func TestTheAuthorGeneratorOffersTheAgentsOwnFileAsOneCandidate(t *testing.T) {
	path, sum := listFile(t, listText)
	cfg := &config.Config{}
	cfg.Work.FunctionsSHA256 = sum
	base := flagsBase()
	base["src/ww_1.cpp"] = []byte("// 0x00401000 OPEN flags=-3 size=6\nvoid f() {}\n")
	gen, err := newGenerator("author", base, cfg, Options{Function: "ww_1", FunctionsFile: path})
	if err != nil {
		t.Fatal(err)
	}
	if gen.Kind() != "author" {
		t.Fatalf("kind = %q", gen.Kind())
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) != 1 {
		t.Fatalf("shard 0 of 1: %d candidates, err %v", len(got), err)
	}
	c := got[0]
	if c.Name != "author:ww_1" || c.Kind != "author" || len(c.Files) != 1 || string(c.Files["src/ww_1.cpp"]) != string(base["src/ww_1.cpp"]) {
		t.Fatalf("candidate = %+v", c)
	}
	c.Files["src/ww_1.cpp"][0] = 'X'
	if base["src/ww_1.cpp"][0] == 'X' {
		t.Fatal("the candidate shares memory with the tree")
	}
	// The one candidate lives in shard 0; other shards of a larger split are empty.
	if other, _ := gen.Generate("h", 1, 2); len(other) != 0 {
		t.Fatalf("shard 1 of 2 has %d candidates", len(other))
	}
	if first, _ := gen.Generate("h", 0, 4); len(first) != 1 {
		t.Fatalf("shard 0 of 4 has %d candidates", len(first))
	}
	if _, err := gen.Generate("h", 0, 0); err == nil {
		t.Error("a zero shard count was accepted")
	}
}

func TestTheAuthorGeneratorNeedsTheFileTheListNames(t *testing.T) {
	path, sum := listFile(t, listText)
	cfg := &config.Config{}
	cfg.Work.FunctionsSHA256 = sum
	base := flagsBase()
	delete(base, "src/ww_1.cpp")
	if _, err := newGenerator("author", base, cfg, Options{Function: "ww_1", FunctionsFile: path}); err == nil || !strings.Contains(err.Error(), "src/ww_1.cpp") {
		t.Fatalf("an agent file that is not in the tree: %v", err)
	}
	if _, err := newGenerator("author", flagsBase(), cfg, Options{Function: "ww_1"}); err == nil {
		t.Fatal("no function list accepted")
	}
}

func TestTheGeneratorsReadAnOpenListWithItsOwnPin(t *testing.T) {
	open := "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\ngap = 16\n"
	path, sum := listFile(t, open)
	cfg := &config.Config{}
	cfg.Work.OpenSHA256 = sum
	cfg.Work.FunctionsSHA256 = strings.Repeat("0", 64) // the matched list's pin must not be used for the open list
	gen, err := newGenerator("flags", flagsBase(), cfg, Options{Function: "ww_1", FunctionsFile: path, OpenList: true})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gen.Generate("h", 0, 1); err != nil || len(got) == 0 {
		t.Fatalf("candidates %d, err %v", len(got), err)
	}
	if _, err := newGenerator("flags", flagsBase(), cfg, Options{Function: "ww_1", FunctionsFile: path}); err == nil {
		t.Fatal("the open list was read with the matched list's pin")
	}
}
