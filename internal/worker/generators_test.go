package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/config"
	"reddington/internal/protocol"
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
	gen, err := newGenerator("flags", flagsBase(), cfg, Options{Function: "ww_1", FunctionsFile: path, served: protocol.RunData{Functions: sum}})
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
	served := protocol.RunData{BaseCommit: strings.Repeat("c", 40), Functions: sum}
	other := protocol.RunData{BaseCommit: strings.Repeat("c", 40), Functions: strings.Repeat("0", 64)}
	cases := map[string]struct {
		cfg  *config.Config
		opts Options
		want string
	}{
		"no list":     {cfg, Options{Function: "ww_1", served: served}, "function list"},
		"no function": {cfg, Options{FunctionsFile: path, served: served}, "function"},
		"unknown":     {cfg, Options{Function: "nope", FunctionsFile: path, served: served}, "nope"},
		// A list that is not the one the coordinator serves: the message names the file, both digests and the base.
		"another digest served": {cfg, Options{Function: "ww_1", FunctionsFile: path, served: other},
			path + " has SHA-256 " + sum + ", but the coordinator serves " + strings.Repeat("0", 64) +
				" for the function list (work.functions) at base " + strings.Repeat("c", 40)},
		// No digest served: nothing to check the list against, and nothing stands in for it.
		"no digest served": {cfg, Options{Function: "ww_1", FunctionsFile: path}, "serves no SHA-256 for the function list"},
		"missing list": {cfg, Options{Function: "ww_1", FunctionsFile: filepath.Join(t.TempDir(), "gone.toml"), served: served},
			"function list"},
		"source missing": {cfg, Options{Function: "ww_1", FunctionsFile: path, served: served}, "base tree"},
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

func TestARomProjectPermutesItsWholeTree(t *testing.T) {
	gen, err := newGenerator("permute", flagsBase(), &config.Config{}, Options{})
	if err != nil || gen.Kind() != "permute" {
		t.Fatalf("permute: %v, %v", gen, err)
	}
	if _, err := newGenerator("nonsense", flagsBase(), &config.Config{}, Options{}); err == nil {
		t.Fatal("an unknown generator was built")
	}
}

func TestAnX86ProjectPermutesTheFunctionsOwnSourceOnly(t *testing.T) {
	path, sum := listFile(t, listText)
	base := map[string][]byte{
		"src/ww_1.cpp":  []byte("// 0x00401000 OPEN flags=-3 size=6\nint f(int a, int b)\n{\n    return a + b;\n}\n"),
		"src/other.cpp": []byte("int g(int a, int b)\n{\n    return a * b;\n}\n"),
	}
	cfg := &config.Config{}
	cfg.Build.MatchGate = config.MatchGateFuncBytes
	cfg.Build.VerifyCommand = "gate --target T.EXE --max-masked 0"
	opts := Options{Function: "ww_1", FunctionsFile: path, served: protocol.RunData{Functions: sum}}
	gen, err := newGenerator("permute", base, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) == 0 {
		t.Fatalf("%d candidates, %v", len(got), err)
	}
	swapped := false
	for _, c := range got {
		text, ok := c.Files["src/ww_1.cpp"]
		if !ok || len(c.Files) != 1 || c.Kind != "permute" {
			t.Fatalf("a candidate touches %v", c.Files)
		}
		if !strings.HasPrefix(string(text), "// 0x00401000 OPEN flags=-3 size=6\n") {
			t.Fatalf("a candidate lost its header:\n%s", text)
		}
		swapped = swapped || strings.Contains(string(text), "return b + a;")
	}
	if !swapped {
		t.Error("no candidate exchanges the operands")
	}
	for _, loose := range []string{"gate --max-masked 4", "gate --max-masked=4", "gate -max-masked 4"} {
		cfg.Build.VerifyCommand = loose
		if _, err := newGenerator("permute", base, cfg, opts); err == nil || !strings.Contains(err.Error(), "4 bytes go uncompared") {
			t.Errorf("%s: %v", loose, err)
		}
	}
}

func TestTheAuthorGeneratorOffersTheAgentsOwnFileAsOneCandidate(t *testing.T) {
	path, sum := listFile(t, listText)
	cfg := &config.Config{}
	base := flagsBase()
	base["src/ww_1.cpp"] = []byte("// 0x00401000 OPEN flags=-3 size=6\nvoid f() {}\n")
	gen, err := newGenerator("author", base, cfg, Options{Function: "ww_1", FunctionsFile: path, served: protocol.RunData{Functions: sum}})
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
	base := flagsBase()
	delete(base, "src/ww_1.cpp")
	if _, err := newGenerator("author", base, cfg, Options{Function: "ww_1", FunctionsFile: path,
		served: protocol.RunData{Functions: sum}}); err == nil || !strings.Contains(err.Error(), "src/ww_1.cpp") {
		t.Fatalf("an agent file that is not in the tree: %v", err)
	}
	if _, err := newGenerator("author", flagsBase(), cfg, Options{Function: "ww_1"}); err == nil {
		t.Fatal("no function list accepted")
	}
}

func TestTheGeneratorsCheckAnOpenListAgainstItsOwnServedDigest(t *testing.T) {
	open := "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\ngap = 16\n"
	path, sum := listFile(t, open)
	cfg := &config.Config{}
	// The matched list's digest must not be used for the open list.
	served := protocol.RunData{Open: sum, Functions: strings.Repeat("0", 64)}
	gen, err := newGenerator("flags", flagsBase(), cfg, Options{Function: "ww_1", FunctionsFile: path, OpenList: true, served: served})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := gen.Generate("h", 0, 1); err != nil || len(got) == 0 {
		t.Fatalf("candidates %d, err %v", len(got), err)
	}
	if _, err := newGenerator("flags", flagsBase(), cfg, Options{Function: "ww_1", FunctionsFile: path, served: served}); err == nil {
		t.Fatal("the open list was read with the matched list's digest")
	}
}
