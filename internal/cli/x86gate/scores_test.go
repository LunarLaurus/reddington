package x86gate

import (
	"os"
	"path/filepath"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/tools/scores"
)

// A SAME function has a row of zeros, a DIFFERENT one a row that counts something, one that did not compile no row,
// and a second run replaces what the first wrote for the functions it looked at.
func TestRegressWritesTheScoreTable(t *testing.T) {
	s := regressTree(t, 3)
	s.objects["f1.cpp"] = x86fixture.OMF([]x86fixture.Func{{Name: "@f1$qv", Code: []byte{0xb0, 0x63, 0xc3}}})
	s.fail["f2.cpp"] = true
	table := filepath.Join(t.TempDir(), "tables", "scores.csv")
	if got, _, errText := regressRun(t, s, "--scores", table); got != 2 || errText != "" {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
	rows, err := scores.Read(table)
	if err != nil {
		t.Fatal(err)
	}
	same, different := rows[scores.Key("WIDGET.EXE", "0x00401000")], rows[scores.Key("WIDGET.EXE", "0x00401003")]
	if len(rows) != 2 || same.Total() != 0 || different.Total() == 0 || different.SourceHash == "" {
		t.Errorf("rows %+v", rows)
	}
	source, err := os.ReadFile("f0.cpp")
	if err != nil {
		t.Fatal(err)
	}
	if same.SourceHash != scores.SourceHash(source) {
		t.Errorf("hash %+v", same)
	}
}
