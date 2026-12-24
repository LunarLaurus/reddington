package landing

import (
	"path/filepath"
	"strings"
	"testing"
)

const symbolMapText = "[[symbol]]\nname = \"___CxxFrameHandler\"\naddress = \"0x0052810c\"\n"

// symbolLander is a lander whose working copy holds the given symbol map, or none when mapText is empty.
func symbolLander(t *testing.T, mapText string, wanted map[string]uint32) *lander {
	t.Helper()
	dir := t.TempDir()
	if mapText != "" {
		write(t, filepath.Join(dir, ".reddington", "symbols.toml"), mapText)
	}
	return &lander{d: Deps{Repo: &Repo{Dir: dir}}, batch: Batch{Symbols: wanted}}
}

func TestReadBatchKeepsTheSymbolsOfTheBatch(t *testing.T) {
	dir := roundsDir(t, "0x00401000,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA}, symbolMapText)
	b, err := ReadBatch(dir, "v1")
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Symbols) != 1 || b.Symbols["___CxxFrameHandler"] != 0x0052810c {
		t.Fatalf("symbols = %v", b.Symbols)
	}
}

func TestReadBatchRefusesASymbolsFileThatIsNotASymbolMap(t *testing.T) {
	dir := roundsDir(t, "0x00401000,6,get,a,-3,a.cpp\n", map[string]string{"a.cpp": srcA},
		"[[symbol]]\nname = \"x\"\naddress = \"nope\"\n")
	if _, err := ReadBatch(dir, "v1"); err == nil {
		t.Fatal("a bad address was accepted")
	}
}

func TestASymbolTheMapHoldsAtTheSameAddressIsAccepted(t *testing.T) {
	l := symbolLander(t, symbolMapText, map[string]uint32{"___CxxFrameHandler": 0x0052810c})
	if err := l.checkSymbols(); err != nil {
		t.Fatalf("checkSymbols = %v", err)
	}
}

func TestASymbolTheMapLacksIsRefusedAndNamed(t *testing.T) {
	l := symbolLander(t, symbolMapText, map[string]uint32{"___CxxFrameHandler": 0x0052810c, "_missing": 0x00401000})
	err := l.checkSymbols()
	if err == nil || !strings.Contains(err.Error(), "_missing (0x00401000) is not in the map") ||
		strings.Contains(err.Error(), "___CxxFrameHandler") {
		t.Fatalf("checkSymbols = %v", err)
	}
}

func TestASymbolTheMapHoldsAtAnotherAddressIsRefusedAndNamed(t *testing.T) {
	l := symbolLander(t, symbolMapText, map[string]uint32{"___CxxFrameHandler": 0x00528200})
	err := l.checkSymbols()
	if err == nil || !strings.Contains(err.Error(), "___CxxFrameHandler is 0x0052810c in the map and 0x00528200 in the batch") {
		t.Fatalf("checkSymbols = %v", err)
	}
}

func TestAProjectWithNoMapFileHoldsNoSymbol(t *testing.T) {
	if err := symbolLander(t, "", nil).checkSymbols(); err != nil {
		t.Fatalf("a batch with no symbol was refused: %v", err)
	}
	err := symbolLander(t, "", map[string]uint32{"_x": 0x00401000}).checkSymbols()
	if err == nil || !strings.Contains(err.Error(), "_x (0x00401000) is not in the map") {
		t.Fatalf("checkSymbols = %v", err)
	}
}

func TestTheSymbolMapPathIsASetting(t *testing.T) {
	l := symbolLander(t, "", map[string]uint32{"___CxxFrameHandler": 0x0052810c})
	write(t, filepath.Join(l.d.Repo.Dir, "tools", "map.toml"), symbolMapText)
	l.o.Project.SymbolsFile = "tools/map.toml"
	if err := l.checkSymbols(); err != nil {
		t.Fatalf("checkSymbols = %v", err)
	}
}
