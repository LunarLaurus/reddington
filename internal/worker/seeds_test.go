package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/config"
	"reddington/internal/engine"
	"reddington/internal/protocol"
)

// countedCtor is a Borland constructor that only counts the object (push ebp; mov ebp,esp; mov eax,[0x401040];
// inc dword [eax]; mov eax,[ebp+8]; pop ebp; ret), then padding and the next function's first byte: the gap of an open
// function as a worker reads it from the target.
var countedCtor = []byte{0x55, 0x8b, 0xec, 0xa1, 0x40, 0x10, 0x40, 0x00, 0xff, 0x00, 0x8b, 0x45, 0x08, 0x5d, 0xc3, 0x90, 0x55}

const openText = "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\ngap = 16\n" +
	"symbol = \"fn_00401000\"\n"

func sha(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])
}

// seedsFixture is a func-bytes project with one open function at 0x401000 in a fixture target, and a matched list beside the
// config (host-staged, outside the tree) whose switch sets the seeds generator tries. The run data served for the two lists
// is their digests.
func seedsFixture(t *testing.T, matched string) (map[string][]byte, *config.Config, Options) {
	t.Helper()
	dir := t.TempDir()
	image := append(append([]byte(nil), countedCtor...), make([]byte, 0x60-len(countedCtor))...)
	target := filepath.Join(dir, "TARGET.EXE")
	if err := os.WriteFile(target, x86fixture.PE(0x400000, image), 0o600); err != nil {
		t.Fatal(err)
	}
	open := filepath.Join(dir, "open.toml")
	if err := os.WriteFile(open, []byte(openText), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "functions.toml"), []byte(matched), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Toolchain.CompilerID = "borland-4.52"
	cfg.Work.Functions = "functions.toml"
	// The tree a func-bytes job sees holds no list: only src/ and include/.
	base := map[string][]byte{"src/other.cpp": []byte("int g;\n")}
	return base, cfg, Options{Function: "ww_1", FunctionsFile: open, OpenList: true, Target: target,
		ConfigPath: filepath.Join(dir, "config.toml"), served: protocol.RunData{Functions: sha(matched), Open: sha(openText)}}
}

// The worker's seeds generator reads the open function's gap from the target and offers each reader's whole source file,
// sized by the function's extent, once per switch set of the pinned matched list.
func TestTheSeedsGeneratorIsBuiltFromTheOpenListAndTheTarget(t *testing.T) {
	matched := "[[function]]\nname = \"ww_2\"\nsource = \"src/ww_2.cpp\"\naddress = \"0x00401050\"\nsize = 4\n" +
		"flags = \"-3 -r-\"\n"
	base, cfg, opts := seedsFixture(t, matched)
	gen, err := newGenerator("seeds", base, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if gen.Kind() != "seeds" {
		t.Fatalf("kind = %q", gen.Kind())
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) == 0 {
		t.Fatalf("%d candidates, err %v", len(got), err)
	}
	src := string(got[0].Files["src/ww_1.cpp"])
	if got[0].Kind != "seeds" || !strings.HasPrefix(src, "// 0x00401000 MATCH flags=-3 -r- size=15\n") {
		t.Fatalf("candidate %s %s:\n%s", got[0].Kind, got[0].Name, src)
	}
}

// With no matched function yet, the generator tries the starting switches of the compiler's family.
func TestTheSeedsGeneratorStartsFromTheFamilysSwitchesWithNothingMatched(t *testing.T) {
	base, cfg, opts := seedsFixture(t, "")
	gen, err := newGenerator("seeds", base, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) == 0 {
		t.Fatalf("%d candidates, err %v", len(got), err)
	}
	if src := string(got[0].Files["src/ww_1.cpp"]); !strings.HasPrefix(src, "// 0x00401000 MATCH flags=-3 size=15\n") {
		t.Fatalf("source:\n%s", src)
	}
}

// A config's compiler_id need not be a profile id: a name that begins with the family's finds its starting switches, and
// matched entries without switches are not counted as an empty set.
func TestTheSeedsGeneratorStartsFromTheFamilyOfAConfigsCompilerName(t *testing.T) {
	flagless := "[[function]]\nname = \"ww_2\"\nsource = \"src/ww_2.cpp\"\naddress = \"0x00401050\"\nsize = 4\n"
	base, cfg, opts := seedsFixture(t, flagless)
	cfg.Toolchain.CompilerID = "borland-cpp-4.5"
	gen, err := newGenerator("seeds", base, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) == 0 {
		t.Fatalf("%d candidates, err %v", len(got), err)
	}
	if src := string(got[0].Files["src/ww_1.cpp"]); !strings.HasPrefix(src, "// 0x00401000 MATCH flags=-3 size=15\n") {
		t.Fatalf("source:\n%s", src)
	}
	for id, want := range map[string]string{"msvc-6.0": "/O2", "msvc": "/O2", "borland-4.52": "-3", "watcom-11": "", "borlandx": ""} {
		if got := startingFlags(id); got != want {
			t.Errorf("startingFlags(%q) = %q, want %q", id, got, want)
		}
	}
}

// In the worker container the config is the host's /data/config.toml and the lists are in the checkout's .reddington/
// (docker/worker-x86/checkout.sh checks them out there): the matched list is found in the checkout when it is not beside the
// config.
func TestTheSeedsGeneratorFindsTheMatchedListInTheCheckout(t *testing.T) {
	matched := "[[function]]\nname = \"ww_2\"\nsource = \"src/ww_2.cpp\"\naddress = \"0x00401050\"\nsize = 4\n" +
		"flags = \"-3 -r-\"\n"
	base, cfg, opts := seedsFixture(t, matched)
	beside := filepath.Join(filepath.Dir(opts.ConfigPath), "functions.toml")
	tree := t.TempDir()
	if err := os.MkdirAll(filepath.Join(tree, ".reddington"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(beside, filepath.Join(tree, ".reddington", "functions.toml")); err != nil {
		t.Fatal(err)
	}
	opts.TreeDir = tree
	gen, err := newGenerator("seeds", base, cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	got, err := gen.Generate("h", 0, 1)
	if err != nil || len(got) == 0 {
		t.Fatalf("%d candidates, err %v", len(got), err)
	}
	if src := string(got[0].Files["src/ww_1.cpp"]); !strings.HasPrefix(src, "// 0x00401000 MATCH flags=-3 -r- size=15\n") {
		t.Fatalf("source:\n%s", src)
	}
}

// The seeds generator works only on the open list, and only with the matched list the coordinator serves.
func TestTheSeedsGeneratorRefusesWhatItCannotTrust(t *testing.T) {
	base, cfg, opts := seedsFixture(t, "")
	noOpen := opts
	noOpen.OpenList = false
	if _, err := newGenerator("seeds", base, cfg, noOpen); err == nil || !strings.Contains(err.Error(), "--open") {
		t.Errorf("without --open: err = %v", err)
	}
	if err := os.WriteFile(filepath.Join(filepath.Dir(opts.ConfigPath), "functions.toml"), []byte("# changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := newGenerator("seeds", base, cfg, opts); err == nil || !strings.Contains(err.Error(), "the coordinator serves") ||
		!strings.Contains(err.Error(), "function list (work.functions)") {
		t.Errorf("a matched list that is not the served one: err = %v", err)
	}
	noTarget := opts
	noTarget.Target = ""
	if _, err := newGenerator("seeds", base, cfg, noTarget); err == nil || !strings.Contains(err.Error(), "target") {
		t.Errorf("without a target: err = %v", err)
	}
}

// A func-bytes run with no generator named takes the first one the config declares: a Visual C++ project that declares
// only seeds is never handed flags, which is Borland's.
func TestAFuncBytesRunDefaultsToTheFirstDeclaredGenerator(t *testing.T) {
	cfg := &config.Config{}
	cfg.Build.MatchGate = config.MatchGateFuncBytes
	cfg.Work.Generators = []string{"seeds", "author"}
	if got := defaultGenerator(cfg); got != "seeds" {
		t.Errorf("default = %q, want seeds", got)
	}
	cfg.Work.Generators = nil
	if got := defaultGenerator(cfg); got != DefaultFuncBytesGenerator {
		t.Errorf("default with none declared = %q, want %q", got, DefaultFuncBytesGenerator)
	}
	rom := &config.Config{}
	rom.Work.Generators = []string{"solve:x"}
	if got := defaultGenerator(rom); got != DefaultGenerator {
		t.Errorf("a ROM project's default = %q, want %q", got, DefaultGenerator)
	}
}

// A function the open list marks as matched with its parent is never taken alone, even when a caller names it.
func TestAFunctionMatchedWithItsParentIsNotWorkedOnAlone(t *testing.T) {
	text := openText + "lease = \"with-parent\"\nparent = \"ww_2\"\n"
	base, cfg, opts := seedsFixture(t, "")
	if err := os.WriteFile(opts.FunctionsFile, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	opts.served.Open = sha(text)
	_, err := newGenerator("seeds", base, cfg, opts)
	if err == nil || !strings.Contains(err.Error(), "matched with its parent function ww_2") {
		t.Fatalf("err = %v", err)
	}
}

// A new-expression needs the library's frame handler as a symbol. The worker offers it only when the project's pinned symbol
// map holds that name at the address the target gives, so the pinned gate command checks it; without the entry the
// generator has no candidate and says which name is missing.
func TestTheSeedsGeneratorOffersANewExpressionOnlyWithTheFrameHandlerInTheProjectsMap(t *testing.T) {
	prog := x86fixture.NewExpressionProgram()
	dir := t.TempDir()
	target := filepath.Join(dir, "TARGET.EXE")
	if err := os.WriteFile(target, prog.Image, 0o600); err != nil {
		t.Fatal(err)
	}
	open := "[[function]]\nname = \"ww_1\"\nsource = \"src/ww_1.cpp\"\naddress = \"0x00401000\"\ngap = 240\nsymbol = \"fn_00401000\"\n"
	openFile := filepath.Join(dir, "open.toml")
	if err := os.WriteFile(openFile, []byte(open), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{}
	cfg.Toolchain.CompilerID = "msvc-5.0-sp3"
	build := func(symbols string) (engine.Generator, error) {
		opts := Options{Function: "ww_1", FunctionsFile: openFile, OpenList: true, Target: target, ConfigPath: filepath.Join(dir, "config.toml"),
			served: protocol.RunData{Open: sha(open)}}
		if symbols != "" {
			opts.SymbolsFile = filepath.Join(dir, "symbols.toml")
			if err := os.WriteFile(opts.SymbolsFile, []byte(symbols), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg.Work.Symbols = "symbols.toml"
			opts.served.Symbols = sha(symbols)
		}
		return newGenerator("seeds", map[string][]byte{"src/other.cpp": []byte("int g;\n")}, cfg, opts)
	}
	count := func(g engine.Generator) int {
		c, err := g.Generate("h", 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		return len(c)
	}
	g, err := build("")
	if err != nil {
		t.Fatal(err)
	}
	if n := count(g); n != 0 {
		t.Errorf("with no symbol map: %d candidates", n)
	}
	held := fmt.Sprintf("[[symbol]]\nname = \"___CxxFrameHandler\"\naddress = \"0x%08x\"\n", x86fixture.FrameHandler)
	if g, err = build(held); err != nil || count(g) != 1 {
		t.Fatalf("with the symbol held: err %v", err)
	}
}
