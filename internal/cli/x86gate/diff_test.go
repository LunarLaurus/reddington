package x86gate

import (
	"strings"
	"testing"
)

func TestDiffShowsTheGatesLineAndBothSides(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes)}}
	got, out, errText := runCommand(t, c, "diff", "--candidate", "cand/a.cpp")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if got != 1 || len(lines) < 4 || !strings.HasPrefix(lines[0], "DIFFERENT ") || !strings.Contains(lines[0], "DISTANCE order=") ||
		lines[1] != "== 0x00401000 target 5 instructions, source 5" || !strings.Contains(out, "-push ebp\n+push esi\n") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

func TestDiffOfAMatchSaysSameAndShowsNothing(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code)}}
	got, out, _ := runCommand(t, c, "diff", "--candidate", "cand/a.cpp")
	if got != 0 || !strings.HasPrefix(out, "SAME ") || strings.Count(out, "\n") != 1 {
		t.Fatalf("exit %d, stdout %q", got, out)
	}
}

func TestDiffReportsASourceThatDoesNotCompile(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() {\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": nil}}
	got, out, _ := runCommand(t, c, "diff", "--candidate", "cand/a.cpp")
	if got != 2 || !strings.HasPrefix(out, "COMPILE-FAILED ") {
		t.Fatalf("exit %d, stdout %q", got, out)
	}
}

func TestDiffRefusesA16BitFunction(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": "// 1:0010 OPEN size=10\nint f();\n"})
	put(t, ".reddington/functions.toml", "[[function]]\nname = \"w_1_0010\"\nsymbol = \"f\"\nsource = \"src/f.cpp\"\n"+
		"address = \"1:0010\"\ngap = 10\n")
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code)}}
	got, _, errText := runCommand(t, c, "diff", "--candidate", "cand/a.cpp")
	if got != 3 || !strings.Contains(errText, "16-bit") || len(c.ran) != 0 {
		t.Fatalf("exit %d, stderr %q, compiled %v", got, errText, c.ran)
	}
}

func TestDiffWantsOneSourceAndAListedFunction(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/a.cpp": openHead + "int f();\n",
		"cand/b.cpp": "// 0x00409999 OPEN size=4\nint f();\n",
	})
	c := &byPath{objects: map[string][]byte{}}
	for _, args := range [][]string{
		{"diff"},
		{"diff", "--candidate", "cand"},
		{"diff", "--candidate", "cand/a.cpp", "--candidate", "cand/b.cpp"},
		{"diff", "--candidate", "cand/b.cpp"},
	} {
		got, _, errText := runCommand(t, c, args[0], args[1:]...)
		if got != 3 || !strings.HasPrefix(errText, "ERROR diff: ") {
			t.Errorf("%v: exit %d, stderr %q", args, got, errText)
		}
	}
	if len(c.ran) != 0 {
		t.Errorf("the compiler ran: %v", c.ran)
	}
}
