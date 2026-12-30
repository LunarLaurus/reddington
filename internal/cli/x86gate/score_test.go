package x86gate

import (
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestScoreListsOpenSourcesNearestFirstAndWritesNothing(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/far.cpp":   openHead + "int f() { return 1; }\n",
		"cand/same.cpp":  openHead + "int f() { return 2; }\n",
		"cand/near.cpp":  openHead + "int f() { return 3; }\n",
		"cand/done.cpp":  matchHead + "int f() { return 4; }\n",
		"cand/notes.cpp": "// no header here\n",
		"cand/lost.cpp":  "// 0x00409999 OPEN size=4\nint f();\n",
		"cand/broke.cpp": openHead + "int f() {\n",
	})
	c := &byPath{objects: map[string][]byte{
		"cand/far.cpp": objectOf(farBytes), "cand/same.cpp": objectOf(code), "cand/near.cpp": objectOf(nearBytes),
		"cand/broke.cpp": nil,
	}}
	before := read(t, "cand/far.cpp")
	got, out, errText := runCommand(t, c, "score", "--candidate", "cand")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if got != 0 || len(lines) != 6 {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
	order := []string{"cand/same.cpp SAME", "cand/near.cpp DIFFERENT", "cand/far.cpp DIFFERENT"}
	for i, prefix := range order {
		if !strings.HasPrefix(lines[i], prefix) {
			t.Errorf("line %d is %q, want it to start %q", i, lines[i], prefix)
		}
	}
	rest := strings.Join(lines[3:5], "\n")
	if !strings.Contains(rest, "cand/broke.cpp COMPILE-FAILED") || !strings.Contains(rest, "cand/lost.cpp ERROR") {
		t.Errorf("sources that could not be gated are not rows: %q", rest)
	}
	if lines[5] != "5 open: 1 now SAME, 2 measured, 2 not measured" {
		t.Errorf("summary %q", lines[5])
	}
	if strings.Contains(out, "done.cpp") || strings.Contains(out, "notes.cpp") {
		t.Errorf("a source that is not open is listed: %q", out)
	}
	if read(t, "cand/far.cpp") != before || read(t, "src/f.cpp") != "(absent)" {
		t.Error("score wrote a file")
	}
	if _, err := os.Stat("src/f.cpp"); err == nil {
		t.Error("score made the kept source")
	}
}

// The fault is the gate's own, so a change to its wording fails here and not silently.
func TestScoreNamesWhereAGuessedDataNameShouldPoint(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/a.cpp":   openHead + "int f() { return 1; }\n",
		"symbols.toml": "[[symbol]]\nname = \"_g_00401004\"\naddress = \"0x00401004\"\n",
	})
	object := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code,
		Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_g_00401004", Rel: true}}}})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": object}}
	got, out, errText := runCommand(t, c, "score", "--candidate", "cand", "--symbols", "symbols.toml")
	if got != 0 || !strings.Contains(out, "; try g_00401008") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

func TestRetargetHintSaysNothingOfAByteDifference(t *testing.T) {
	if got := retargetHint("byte 3 differs"); got != "" {
		t.Fatalf("hint %q", got)
	}
}

func TestScoreOneBadSourceDoesNotEndTheRun(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/a.cpp": "// 0x00401000 OPEN flags=-Ievil size=10\nint f();\n",
		"cand/b.cpp": openHead + "int f() { return 1; }\n",
	})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code), "cand/b.cpp": objectOf(nearBytes)}}
	got, out, _ := runCommand(t, c, "score", "--candidate", "cand")
	if got != 0 || !strings.Contains(out, "cand/a.cpp REFUSED") || !strings.Contains(out, "cand/b.cpp DIFFERENT") {
		t.Fatalf("exit %d, stdout %q", got, out)
	}
}
