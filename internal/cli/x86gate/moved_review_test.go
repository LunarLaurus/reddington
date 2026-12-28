package x86gate

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

// movedList is a function list of one function, at 0x401000 and 9 bytes long: the target's part of it at that address.
const movedList = `[[function]]
name = "ww_00401000"
symbol = "f"
source = "src/f.cpp"
address = "0x00401000"
size = 9
flags = "-3"
`

// movedScratch is a scratch tree whose function, test ecx,ecx; je L; ret; L: inc eax; ret, lies in the target with L
// moved to 0x401040 and the jump made long: the comparison that follows moved blocks finds it SAME-MOVED.
func movedScratch(t *testing.T) *stub {
	t.Helper()
	t.Chdir(t.TempDir())
	target := make([]byte, 0x90)
	copy(target, []byte{0x85, 0xc9, 0x0f, 0x84, 0x38, 0, 0, 0, 0xc3})
	copy(target[0x40:], []byte{0x40, 0xc3})
	for path, data := range map[string][]byte{
		".reddington/functions.toml": []byte(movedList),
		"src/f.cpp":                  []byte("int f(int);"),
		"WIDGET.EXE":                 x86fixture.PE(0x400000, target),
	} {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return &stub{object: x86fixture.OMF([]x86fixture.Func{{Name: "@f$qi",
		Code: []byte{0x85, 0xc9, 0x74, 0x01, 0xc3, 0x40, 0xc3}}})}
}

func TestASameMovedFunctionNeverExitsZero(t *testing.T) {
	s := movedScratch(t)
	if got, out, errText := gateRun(t, s, "--moved-blocks"); got != exitMoved || !strings.HasPrefix(out, "SAME-MOVED ") {
		t.Errorf("single run: exit %d, stdout %q, stderr %q", got, out, errText)
	}
	if got, out, _ := gateRun(t, s); got != 1 || !strings.HasPrefix(out, "DIFFERENT ") {
		t.Errorf("without the option: exit %d, stdout %q", got, out)
	}
	regress := func(extra ...string) (int, string, string) {
		var out, errb bytes.Buffer
		code := run(append([]string{"regress", "--target", "WIDGET.EXE", "--compiler-dir", "cc"}, extra...), &out, &errb, s)
		return code, out.String(), errb.String()
	}
	if got, out, errText := regress("--moved-blocks"); got != exitMoved || !strings.Contains(out, "1 SAME-MOVED,") {
		t.Errorf("regress: exit %d, stdout %q, stderr %q", got, out, errText)
	}
	expect := filepath.Join(t.TempDir(), "moved.toml")
	if err := os.WriteFile(expect, []byte("[[moved]]\nname = \"ww_00401000\"\naddress = \"0x00401000\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, out, errText := regress("--moved-blocks", "--expect-moved", expect); got != 0 ||
		!strings.Contains(out, "1 SAME-MOVED (1 expected),") {
		t.Errorf("regress with the function expected: exit %d, stdout %q, stderr %q", got, out, errText)
	}
	if got, _, errText := regress("--expect-moved", expect); got != 3 || !strings.Contains(errText, "needs --moved-blocks") {
		t.Errorf("--expect-moved alone: exit %d, stderr %q", got, errText)
	}
}

func TestAnExpectedMovedEntryMustNameAFunctionOfTheList(t *testing.T) {
	list := []gate.Function{{Name: "ww_00401000", Address: 0x401000}}
	for name, text := range map[string]string{
		"a name the list lacks": "[[moved]]\nname = \"ww_00402000\"\naddress = \"0x00402000\"\n",
		"another address":       "[[moved]]\nname = \"ww_00401000\"\naddress = \"0x00401004\"\n",
		"the same one twice":    strings.Repeat("[[moved]]\nname = \"ww_00401000\"\naddress = \"0x00401000\"\n", 2),
		"an unknown key":        "[[moved]]\nname = \"ww_00401000\"\naddress = \"0x00401000\"\nsize = 7\n",
		"no address":            "[[moved]]\nname = \"ww_00401000\"\n",
	} {
		path := filepath.Join(t.TempDir(), "moved.toml")
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := loadExpectedMoved(path, list); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// TestAMovedFunctionNeverCountsAsSameInAnyReport checks every report a regress run writes: the JSON summary, the gate table
// that tools/progress.py reads, and the inline table, whose rows only a SAME verdict may prove.
func TestAMovedFunctionNeverCountsAsSameInAnyReport(t *testing.T) {
	proof := []gate.InlineProof{{Name: "??1C@@QAE@XZ", Address: 0x401100, Size: 8}}
	moved := gate.Result{Function: gate.Function{Name: "f", Address: 0x401000, Size: 16},
		Verdict: gate.Verdict{Moved: true, Resolved: 1, Inline: proof, Reason: "16 bytes in 2 pieces"}}
	results := []gate.Result{moved}
	sum := summarize(results)

	var out bytes.Buffer
	if err := writeJSON(&out, results, sum); err != nil {
		t.Fatal(err)
	}
	var rep struct {
		Functions []struct {
			Verdict string `json:"verdict"`
		} `json:"functions"`
		Summary  map[string]int `json:"summary"`
		ExitCode int            `json:"exit_code"`
	}
	if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
		t.Fatal(err)
	}
	if rep.Summary["same"] != 0 || rep.Summary["same_moved"] != 1 || rep.Functions[0].Verdict != "SAME-MOVED" ||
		rep.Summary["same_moved_unexpected"] != 1 || rep.ExitCode != exitMoved {
		t.Errorf("report %s", out.String())
	}

	dir := t.TempDir()
	table, inline := filepath.Join(dir, "gate.csv"), filepath.Join(dir, "inline.csv")
	if err := writeTable(table, results, sum); err != nil {
		t.Fatal(err)
	}
	if err := writeInlineTable(inline, results, sum); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(table)
	if err != nil {
		t.Fatal(err)
	}
	// progress.py counts a row only when its verdict column is exactly SAME.
	if !strings.Contains(string(raw), "\n0x00401000,16,SAME-MOVED,1,0\n") {
		t.Errorf("gate table:\n%s", raw)
	}
	if raw, err = os.ReadFile(inline); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "0x00401100") {
		t.Errorf("a SAME-MOVED verdict proved an inline function:\n%s", raw)
	}
}
