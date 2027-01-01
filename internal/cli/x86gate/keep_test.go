package x86gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// The tests of keep, score and diff share these: a compiler that answers by source (byPath), a scratch tree whose list
// holds one open function (keepTree), and the objects of three attempts of different nearness.

// byPath is a compiler that writes the object it was given for the source it is asked to compile. A source with a nil
// object does not compile, and a source it does not know is an error of the test.
type byPath struct {
	mu      sync.Mutex
	objects map[string][]byte
	ran     map[string]int
}

func (b *byPath) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	var out string
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			out = p
		}
	}
	for _, a := range args {
		object, known := b.objects[a]
		if !known {
			continue
		}
		b.mu.Lock()
		if b.ran == nil {
			b.ran = map[string]int{}
		}
		b.ran[a]++
		b.mu.Unlock()
		if object == nil {
			return []byte("Error: syntax error\n"), errors.New("exit status 1")
		}
		return nil, os.WriteFile(out, object, 0o600)
	}
	return nil, errors.New("test: a source the compiler was not given an object for: " + strings.Join(args, " "))
}

// objectOf is the object a compile of a function with these bytes writes.
func objectOf(c []byte) []byte {
	return x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: c}})
}

// withBytes is code with the byte at each position changed to the value given.
func withBytes(changes map[int]byte) []byte {
	out := append([]byte{}, code...)
	for at, b := range changes {
		out[at] = b
	}
	return out
}

const openList = `[[function]]
name = "ww_00401000"
symbol = "f"
source = "src/f.cpp"
address = "0x00401000"
gap = 10
`

const (
	openHead  = "// 0x00401000 OPEN flags=-3 size=10\n"
	matchHead = "// 0x00401000 MATCH flags=-3 size=10\n"
)

// keepTree makes a scratch tree whose function list holds one open function, and writes the files given (path to text).
func keepTree(t *testing.T, files map[string]string) {
	t.Helper()
	scratch(t, "")
	if err := os.Remove("src/f.cpp"); err != nil {
		t.Fatal(err)
	}
	put(t, ".reddington/functions.toml", openList)
	if err := os.MkdirAll("cand", 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range files {
		put(t, name, text)
	}
}

func put(t *testing.T, name, text string) {
	t.Helper()
	if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, name string) string {
	t.Helper()
	text, err := os.ReadFile(name)
	if err != nil {
		return "(absent)"
	}
	return string(text)
}

// runCommand runs one command of the program against the tree.
func runCommand(t *testing.T, c *byPath, command string, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{command, "--target", "WIDGET.EXE", "--compiler-dir", "cc"}, extra...)
	var out, errb bytes.Buffer
	got := run(args, &out, &errb, c)
	return got, out.String(), errb.String()
}

// near, far and hopeless are three attempts at the function: nearer, further and a tenth of nothing right.
var (
	nearBytes     = withBytes(map[int]byte{0: 0x56})
	farBytes      = withBytes(map[int]byte{0: 0x56, 1: 0x89, 8: 0x5e})
	hopelessBytes = bytes.Repeat([]byte{0x90}, 10)
)

func TestKeepWritesAMatchAsAMatch(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "// OPEN: old words\n// DISTANCE order=9 size=0 slots=0 regs_local=0 regs_eval=0 bytes=9\nint f() { return 0; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code), "src/f.cpp": objectOf(code)}}
	got, out, errText := runCommand(t, c, "keep", "--candidate", "cand")
	want := matchHead + "int f() { return 0; }\n"
	if got != 0 || read(t, "src/f.cpp") != want || !strings.Contains(out, "KEPT match src/f.cpp <- cand/a.cpp: SAME") {
		t.Fatalf("exit %d, stdout %q, stderr %q, kept %q", got, out, errText, read(t, "src/f.cpp"))
	}
}

func TestKeepTakesBackAMatchThatDoesNotPassTheGateWhereItIsWritten(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 0; }\n"})
	// The compiler is made to answer differently for the file once it is at the kept path.
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code), "src/f.cpp": objectOf(nearBytes)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "FAILED src/f.cpp") || !strings.Contains(out, "taken back") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
	kept := openHead + "// OPEN: kept words\nint f() { return 2; }\n"
	put(t, "src/f.cpp", kept)
	c = &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code), "src/f.cpp": objectOf(farBytes)}}
	// The kept source measures; the candidate matches; the re-gate of the written file answers with the far object.
	_, out, _ = runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "FAILED") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepWritesAFirstAttemptWithItsDistanceAndNote(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes)}}
	got, out, errText := runCommand(t, c, "keep", "--candidate", "cand/a.cpp", "--note", "the first register differs")
	text := read(t, "src/f.cpp")
	if got != 0 || !strings.HasPrefix(text, openHead+"// OPEN: the first register differs\n// DISTANCE order=") ||
		!strings.HasSuffix(text, "\nint f() { return 1; }\n") || !strings.Contains(out, "KEPT first attempt") {
		t.Fatalf("exit %d, stdout %q, stderr %q, kept %q", got, out, errText, text)
	}
}

func TestKeepNeedsATenthOfTheBytesForAFirstAttempt(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(hopelessBytes)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "a first attempt needs a tenth") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepFloorIsTheOneGivenAndATenthOtherwise(t *testing.T) {
	for _, tc := range []struct {
		floor  []string
		object []byte
		says   string
		kept   bool
	}{
		{nil, hopelessBytes, "a first attempt needs a tenth", false},
		{[]string{"--floor", "10"}, hopelessBytes, "a first attempt needs a tenth", false},
		{[]string{"--floor", "100"}, nearBytes, "a first attempt needs 100 percent", false},
		{[]string{"--floor", "50"}, nearBytes, "KEPT first attempt", true},
	} {
		keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
		c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(tc.object)}}
		_, out, errText := runCommand(t, c, "keep", append([]string{"--candidate", "cand"}, tc.floor...)...)
		if !strings.Contains(out, tc.says) || (read(t, "src/f.cpp") != "(absent)") != tc.kept {
			t.Errorf("floor %v: stdout %q, stderr %q", tc.floor, out, errText)
		}
	}
}

func TestKeepRefusesAFloorOutOfRange(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f();\n"})
	for _, floor := range []string{"-1", "0", "9", "101"} {
		if got, _, errText := runCommand(t, &byPath{}, "keep", "--candidate", "cand", "--floor", floor); got != 3 ||
			!strings.Contains(errText, "--floor") {
			t.Errorf("floor %s: exit %d, stderr %q", floor, got, errText)
		}
	}
}

func TestKeepTakesTheNearerAndLeavesWhatIsNotNearer(t *testing.T) {
	kept := openHead + "// OPEN: kept words\nint f() { return 2; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"src/f.cpp": objectOf(nearBytes), "cand/a.cpp": objectOf(farBytes)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "is not nearer") {
		t.Fatalf("a further candidate replaced the kept source: stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
	// The same distance is not nearer either.
	c = &byPath{objects: map[string][]byte{"src/f.cpp": objectOf(nearBytes), "cand/a.cpp": objectOf(nearBytes)}}
	_, out, _ = runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "is not nearer") {
		t.Fatalf("an equal candidate replaced the kept source: stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
	// A nearer one does, and its OPEN line is the kept one's when no note is given.
	c = &byPath{objects: map[string][]byte{"src/f.cpp": objectOf(farBytes), "cand/a.cpp": objectOf(nearBytes)}}
	_, out, _ = runCommand(t, c, "keep", "--candidate", "cand")
	text := read(t, "src/f.cpp")
	if !strings.HasPrefix(text, openHead+"// OPEN: kept words\n// DISTANCE order=") || !strings.Contains(out, "KEPT nearer") ||
		!strings.Contains(out, "(was DISTANCE ") || !strings.HasSuffix(text, "return 1; }\n") {
		t.Fatalf("stdout %q, kept %q", out, text)
	}
}

func TestKeepPicksTheNearestOfManyCandidatesInOneRun(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/a.cpp": openHead + "int f() { return 1; }\n",
		"cand/b.cpp": openHead + "int f() { return 2; }\n",
		"cand/c.cpp": openHead + "int f() { return 3; }\n",
	})
	c := &byPath{objects: map[string][]byte{
		"cand/a.cpp": objectOf(farBytes), "cand/b.cpp": objectOf(nearBytes), "cand/c.cpp": nil,
	}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand", "--jobs", "3")
	if !strings.HasSuffix(read(t, "src/f.cpp"), "return 2; }\n") || !strings.Contains(out, "<- cand/b.cpp") ||
		!strings.Contains(out, "1 functions: 1 written (0 SAME, 0 nearer, 1 first attempts)") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepNeverReplacesAMatch(t *testing.T) {
	kept := matchHead + "int f() { return 0; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "a MATCH is never replaced") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
	if c.ran["src/f.cpp"] != 0 {
		t.Error("a source headed MATCH was compiled for nothing")
	}
}

func TestKeepMakesNoMatchOfACandidateThatSaysMatch(t *testing.T) {
	// The candidate's own header claims MATCH. The gate says it is only near, so what is written says OPEN.
	keepTree(t, map[string]string{"cand/a.cpp": matchHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes)}}
	runCommand(t, c, "keep", "--candidate", "cand")
	if text := read(t, "src/f.cpp"); !strings.HasPrefix(text, openHead) {
		t.Fatalf("a header the gate did not give: %q", text)
	}
}

func TestKeepLeavesAKeptSourceThatCannotBeMeasured(t *testing.T) {
	broken := openHead + "// OPEN: half written\nint f( { \n"
	keepTree(t, map[string]string{"src/f.cpp": broken, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"src/f.cpp": nil, "cand/a.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != broken || !strings.Contains(out, "cannot be measured") {
		t.Fatalf("a source that does not compile was replaced: stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepLeavesTheKeptSourceWhenTheCandidateDoesNotCompile(t *testing.T) {
	kept := openHead + "// OPEN: kept words\nint f() { return 2; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int f() {\n"})
	c := &byPath{objects: map[string][]byte{"src/f.cpp": objectOf(nearBytes), "cand/a.cpp": nil}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "COMPILE-FAILED") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepTakesTheFunctionFromTheListAndNotFromTheHeader(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/a.cpp": "// 0x00409999 OPEN flags=-3 size=10\nint f() { return 1; }\n",
		"cand/b.cpp": "// a note, no header\nint f() { return 1; }\n",
	})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code), "cand/b.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "has no function at the address of its header, 0x00409999") ||
		!strings.Contains(out, "the first line is not a function header") || len(c.ran) != 0 {
		t.Fatalf("stdout %q, kept %q, compiled %v", out, read(t, "src/f.cpp"), c.ran)
	}
}

func TestKeepRefusesASourceHeldAmongOthers(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	put(t, ".reddington/functions.toml", openList+"[[function]]\nname = \"ww_00401010\"\nsymbol = \"g\"\nsource = \"src/f.cpp\"\n"+
		"address = \"0x00401010\"\ngap = 10\n")
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "holds more than one function") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepTakesTheSwitchesOfItsHeaderAndTheFlagsFile(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": "// 0x00401000 OPEN flags=-3 -O2 size=10\nint f() { return 1; }\n"})
	var seen []string
	c := &recorder{byPath: byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code)}}, seen: &seen}
	run([]string{"keep", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--candidate", "cand"}, &bytes.Buffer{}, &bytes.Buffer{}, c)
	if !strings.Contains(strings.Join(seen, " "), "-O2") {
		t.Fatalf("the header's switches were not used: %v", seen)
	}
	put(t, ".reddington/flags", "-5\n")
	seen = nil
	run([]string{"keep", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--candidate", "cand"}, &bytes.Buffer{}, &bytes.Buffer{}, c)
	if joined := strings.Join(seen, " "); !strings.Contains(joined, "-5") || strings.Contains(joined, "-O2") {
		t.Fatalf("the flags file did not win: %v", seen)
	}
}

// recorder is a byPath that also remembers the arguments of the last compile.
type recorder struct {
	byPath
	seen *[]string
}

func (r *recorder) Run(ctx context.Context, dir string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", dir, args); done {
		return out, nil
	}
	*r.seen = args
	return r.byPath.Run(ctx, dir, args)
}

func TestKeepLeavesTheKeptSourceAloneWhenAFolderThatHoldsItIsNamed(t *testing.T) {
	kept := openHead + "// OPEN: kept words\nint f() { return 2; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept})
	c := &byPath{objects: map[string][]byte{"src/f.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "src")
	if read(t, "src/f.cpp") != kept || c.ran["src/f.cpp"] != 0 || !strings.HasPrefix(out, "0 functions: 0 written") {
		t.Fatalf("stdout %q, kept %q, compiled %v", out, read(t, "src/f.cpp"), c.ran)
	}
}

func TestKeepMakesNoMatchOfASameThatMasksBytes(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	// The call's four bytes are covered by a fixup the symbol map does not resolve: SAME with 4 masked bytes.
	masked := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code, Fixups: []int{4}}})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": masked, "src/f.cpp": masked}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand", "--max-masked", "4")
	if read(t, "src/f.cpp") != "(absent)" || strings.Contains(out, "KEPT") || strings.Contains(out, "FAILED") ||
		!strings.Contains(out, "STAYS") {
		t.Fatalf("a SAME that masks bytes was kept as a match: stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepLeavesAKeptSourceThatHeadsAnotherFunction(t *testing.T) {
	kept := "// 0x00401010 OPEN flags=-3 size=10\nint g() { return 2; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	put(t, ".reddington/functions.toml", openList+"[[function]]\nname = \"ww_00401010\"\nsymbol = \"g\"\nsource = \"src/g.cpp\"\n"+
		"address = \"0x00401010\"\ngap = 10\n")
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code), "src/f.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "no function header this command can read") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepLeavesAKeptSourceThatHoldsMoreThanOneFunction(t *testing.T) {
	kept := openHead + "// 0x00402000 MATCH flags=-3 size=8\nint f() { return 2; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code), "src/f.cpp": objectOf(nearBytes)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "the kept source holds more than one function") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepLeavesAKeptSourceThatAlreadyMatches(t *testing.T) {
	kept := openHead + "// OPEN: out of date\nint f() { return 2; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes), "src/f.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "already matches (its header still says OPEN)") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepCannotCompareWithAKeptSourceThatMasksBytes(t *testing.T) {
	kept := openHead + "// OPEN: words\nint f() { return 2; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int f() { return 1; }\n"})
	masked := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code, Fixups: []int{4}}})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes), "src/f.cpp": masked}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand", "--max-masked", "4")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "the kept source gave no distance") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepKeepsTheWordsOfTheCandidateWhenNothingElseSaysWhatDiffers(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "// OPEN: the candidate's words\nint f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes)}}
	runCommand(t, c, "keep", "--candidate", "cand")
	if text := read(t, "src/f.cpp"); !strings.HasPrefix(text, openHead+"// OPEN: the candidate's words\n// DISTANCE order=") {
		t.Fatalf("kept %q", text)
	}
}

func TestKeepReadsSourcesOfAFolderAndNothingElse(t *testing.T) {
	keepTree(t, map[string]string{
		"cand/a.cpp":  openHead + "int f() { return 1; }\n",
		"cand/a.txt":  openHead + "not a source\n",
		"cand/b.cpp.": openHead + "not a source either\n",
	})
	if err := os.MkdirAll("cand/deeper.cpp", 0o755); err != nil {
		t.Fatal(err)
	}
	put(t, "cand/deeper.cpp/c.cpp", openHead+"in a subfolder\n")
	// Were a.txt read, its object (an exact match) would win.
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes), "cand/a.txt": objectOf(code),
		"cand/deeper.cpp/c.cpp": objectOf(code)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if len(c.ran) != 1 || strings.Contains(out, "a.txt") || strings.Contains(out, "deeper") || strings.Contains(out, "KEPT match") ||
		!strings.Contains(out, "<- cand/a.cpp") {
		t.Fatalf("stdout %q, compiled %v", out, c.ran)
	}
}

// bigTree is a scratch tree whose function is 100 bytes long, and a candidate for it whose first 99 bytes are wrong at
// as many positions as given.
func bigTree(t *testing.T, wrong int) *byPath {
	t.Helper()
	keepTree(t, map[string]string{"cand/a.cpp": "// 0x00401000 OPEN flags=-3 size=100\nint f() { return 1; }\n"})
	put(t, ".reddington/functions.toml", strings.Replace(openList, "gap = 10", "gap = 100", 1))
	target := append(bytes.Repeat([]byte{0x90}, 99), 0xc3)
	if err := os.WriteFile("WIDGET.EXE", x86fixture.PE(0x400000, target), 0o600); err != nil {
		t.Fatal(err)
	}
	ours := append([]byte{}, target...)
	for i := range wrong {
		ours[i] = 0xcc
	}
	return &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(ours)}}
}

func TestKeepReadsBackWhatItWrote(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes), "src/f.cpp": objectOf(nearBytes)}}
	runCommand(t, c, "keep", "--candidate", "cand")
	written := read(t, "src/f.cpp")
	if !strings.Contains(written, "// DISTANCE order=") || !strings.Contains(written, "size=0") {
		t.Fatalf("kept %q", written)
	}
	// The source it wrote is gated as the kept source this time: a measured distance, not a refusal.
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if !strings.Contains(out, "is not nearer: DISTANCE") || read(t, "src/f.cpp") != written {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepComparesSourcesOnlyOverTheSizeOfTheKeptOne(t *testing.T) {
	// The candidate declares 5 bytes and ends in a ret there: its DISTANCE is over a shorter stretch of the target and
	// looks nearer than the kept source's, which is measured over all 10.
	kept := openHead + "// OPEN: kept words\nint f() { return 2; }\n"
	stub := "// 0x00401000 OPEN flags=-3 size=5\nint f() { return 1; }\n"
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": stub})
	short := []byte{0x55, 0x8b, 0xec, 0x5d, 0xc3}
	c := &byPath{objects: map[string][]byte{"src/f.cpp": objectOf(farBytes), "cand/a.cpp": objectOf(short)}}
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != kept || !strings.Contains(out, "cand/a.cpp declares size 5") {
		t.Fatalf("a shorter stretch replaced the kept source: stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
	// With the same size declared it is a fair comparison, and the stub is nearer.
	put(t, "cand/a.cpp", "// 0x00401000 OPEN flags=-3 size=10\nint f() { return 1; }\n")
	c = &byPath{objects: map[string][]byte{"src/f.cpp": objectOf(farBytes), "cand/a.cpp": objectOf(nearBytes)}}
	_, out, _ = runCommand(t, c, "keep", "--candidate", "cand")
	if !strings.Contains(out, "KEPT nearer") {
		t.Fatalf("stdout %q", out)
	}
}

func TestKeepTakesNoStubAsAFirstAttempt(t *testing.T) {
	// The function is 100 bytes long; the candidate declares 5 and its 4 first bytes are right.
	c := bigTree(t, 0)
	put(t, "cand/a.cpp", "// 0x00401000 OPEN flags=-3 size=5\nint f() { return 1; }\n")
	c.objects["cand/a.cpp"] = objectOf([]byte{0x90, 0x90, 0x90, 0x90, 0xc3})
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if read(t, "src/f.cpp") != "(absent)" || !strings.Contains(out, "a first attempt needs a tenth") {
		t.Fatalf("a stub was kept: stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepComparesFirstAttemptsOverTheLargestSize(t *testing.T) {
	c := bigTree(t, 50)
	put(t, "cand/b.cpp", "// 0x00401000 OPEN flags=-3 size=5\nint f() { return 2; }\n")
	c.objects["cand/b.cpp"] = objectOf([]byte{0x90, 0x90, 0x90, 0x90, 0xc3})
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if !strings.Contains(out, "<- cand/a.cpp") || !strings.Contains(out, "cand/b.cpp declares size 5") ||
		!strings.Contains(read(t, "src/f.cpp"), "return 1;") {
		t.Fatalf("stdout %q, kept %q", out, read(t, "src/f.cpp"))
	}
}

func TestKeepRefusesANoteThatTheGateWouldRefuseNextTime(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(nearBytes)}}
	for _, note := range []string{"two\nlines", "size=9 is wrong", "all flags=-3", "behind=4 too", "carriage\rreturn"} {
		got, _, errText := runCommand(t, c, "keep", "--candidate", "cand", "--note", note)
		if got != 3 || !strings.Contains(errText, "--note") || read(t, "src/f.cpp") != "(absent)" {
			t.Errorf("note %q: exit %d, stderr %q", note, got, errText)
		}
	}
	// Words that only look alike are fine.
	alike := "the resize=none path and subflags=x"
	if got, _, errText := runCommand(t, c, "keep", "--candidate", "cand", "--note", alike); got != 0 {
		t.Errorf("exit %d, stderr %q", got, errText)
	}
}

func TestKeepFirstAttemptNeedsAtLeastATenthOfTheTargetRight(t *testing.T) {
	// 90 of the 100 bytes wrong leaves 10 right: exactly a tenth is enough, one byte less is not.
	c := bigTree(t, 90)
	_, out, _ := runCommand(t, c, "keep", "--candidate", "cand")
	if !strings.Contains(out, "KEPT first attempt") || !strings.HasPrefix(read(t, "src/f.cpp"), "// 0x00401000 OPEN") {
		t.Fatalf("a tenth right was refused: stdout %q", out)
	}
	c = bigTree(t, 91)
	_, out, _ = runCommand(t, c, "keep", "--candidate", "cand")
	if !strings.Contains(out, "a first attempt needs a tenth") || read(t, "src/f.cpp") != "(absent)" {
		t.Fatalf("less than a tenth right was kept: stdout %q", out)
	}
}

func TestKeepWithStrictPathsRefusesAListInsideTheTree(t *testing.T) {
	keepTree(t, map[string]string{"cand/a.cpp": openHead + "int f() { return 1; }\n"})
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": objectOf(code)}}
	got, _, errText := runCommand(t, c, "keep", "--candidate", "cand", "--strict-paths")
	if got != 3 || !strings.Contains(errText, "ERROR") || read(t, "src/f.cpp") != "(absent)" {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
}

func TestKeepNeedsACandidate(t *testing.T) {
	keepTree(t, nil)
	if got, _, errText := runCommand(t, &byPath{}, "keep"); got != 3 || !strings.Contains(errText, "--candidate is required") {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
}

func TestKeptTextChangesOnlyTheHeaderLines(t *testing.T) {
	text := "\n// 0x00401000 OPEN flags=-3 size=10 behind=4\n// OPEN: old\n// DISTANCE order=1\n// a note\nint f() {\n// OPEN: in the body\n}\n"
	got := keptText(text, true, nil, "ignored")
	want := "\n// 0x00401000 MATCH flags=-3 size=10 behind=4\n// a note\nint f() {\n// OPEN: in the body\n}\n"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	crlf := keptText("// 0x00401000 MATCH size=10\r\nint f();\r\n", false, nil, "")
	if crlf != "// 0x00401000 OPEN size=10\r\n// OPEN: does not match yet.\r\nint f();\r\n" {
		t.Fatalf("crlf: %q", crlf)
	}
}
