package x86gate

import (
	"bytes"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/tools/headers"
)

// named is an object whose one function is called name, as Borland spells it.
func named(name string) []byte {
	return x86fixture.OMF([]x86fixture.Func{{Name: "@" + name + "$qv", Code: code}})
}

// bySource answers with the object of the function the source being compiled defines.
func bySource(objects map[string][]byte) *byText {
	c := &byText{by: objects, other: named("fn_00401000")}
	for word := range objects {
		c.words = append(c.words, word)
	}
	return c
}

func nameRun(t *testing.T, c *byText, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"name", "--target", "WIDGET.EXE", "--compiler-dir", "cc"}, extra...)
	var out, errb bytes.Buffer
	got := run(args, &out, &errb, c)
	return got, out.String(), errb.String()
}

const (
	addressList = `[[function]]
name = "ww_00401000"
symbol = "fn_00401000"
source = "src/f.cpp"
address = "0x00401000"
size = 10
`
	matched       = matchHead + "int fn_00401000() { return 0; }\n"
	renamedSource = matchHead + "// fn_00401000 (src: GUESS, low)\nint AddScore() { return 0; }\n"
)

func nameArgs(extra ...string) []string {
	return append([]string{"--source", "src/f.cpp", "--as", "AddScore", "--from", "GUESS", "--confidence", "low"}, extra...)
}

func TestNameRenamesTheDefinitionUnderItsMarkerAndListsIt(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": matched, ".reddington/functions.toml": addressList})
	c := bySource(map[string][]byte{"int AddScore()": named("AddScore")})
	got, out, errText := nameRun(t, c, nameArgs()...)
	if got != 0 || read(t, "src/f.cpp") != renamedSource || !strings.Contains(out, "fn_00401000 -> AddScore (src: GUESS, low)") {
		t.Fatalf("exit %d, stdout %q, stderr %q, source %q", got, out, errText, read(t, "src/f.cpp"))
	}
	got, out, errText = nameRun(t, c, "--list")
	if got != 0 || !strings.Contains(out, "0x00401000 AddScore (src: GUESS, low) src/f.cpp") ||
		!strings.Contains(out, "1 guessed names") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

func TestNamePutsTheSourceBackWhenTheGateAnswersOtherwise(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": matched, ".reddington/functions.toml": addressList})
	// Once renamed, the object no longer holds a function the gate can tell apart by the new name.
	c := bySource(map[string][]byte{"int AddScore()": x86fixture.OMF([]x86fixture.Func{{Name: "@AddScore$qa", Code: code},
		{Name: "@AddScoreTwice$qv", Code: code}})})
	got, out, errText := nameRun(t, c, nameArgs()...)
	if got != 1 || read(t, "src/f.cpp") != matched || !strings.Contains(out, "left as it was") {
		t.Fatalf("exit %d, stdout %q, stderr %q, source %q", got, out, errText, read(t, "src/f.cpp"))
	}
}

func TestNameRefusesANameAnotherFunctionHas(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": matched, ".reddington/functions.toml": addressList,
		"src/g.cpp": "// 0x00402000 OPEN\n// fn_00402000 (src: EXE, high)\nvoid AddScore() {}\n"})
	got, _, errText := nameRun(t, bySource(nil), nameArgs()...)
	if got != 3 || read(t, "src/f.cpp") != matched || !strings.Contains(errText, "already names 0x00402000") {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
}

func TestNameRefusesANameAnotherSourceDefines(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": matched, ".reddington/functions.toml": addressList,
		"src/g.cpp": "// 0x00402000 OPEN\nvoid AddScore()\n{\n}\n"})
	got, _, errText := nameRun(t, bySource(nil), nameArgs()...)
	if got != 3 || read(t, "src/f.cpp") != matched || !strings.Contains(errText, "src/g.cpp already defines AddScore") {
		t.Fatalf("exit %d, stderr %q", got, errText)
	}
}

func TestNameAllowsACallerAndAMethodOfThatName(t *testing.T) {
	keepTree(t, map[string]string{"src/f.cpp": matched, ".reddington/functions.toml": addressList,
		"src/g.cpp": "void AddScore();\nvoid Other::AddScore() {}\nvoid g() { AddScore(); }\n"})
	c := bySource(map[string][]byte{"int AddScore()": named("AddScore")})
	if got, out, errText := nameRun(t, c, nameArgs()...); got != 0 || read(t, "src/f.cpp") != renamedSource {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

func TestKeepCarriesTheGuessedNameToARewrite(t *testing.T) {
	kept := openHead + "// OPEN: kept words\n// fn_00401000 (src: GUESS, low)\nint AddScore() { return 2; }\n"
	list := strings.Replace(openList, `symbol = "f"`, `symbol = "AddScore"`, 1)
	keepTree(t, map[string]string{"src/f.cpp": kept, "cand/a.cpp": openHead + "int fn_00401000() { return 0; }\n",
		".reddington/functions.toml": list})
	c := bySource(map[string][]byte{
		"return 2":                   x86fixture.OMF([]x86fixture.Func{{Name: "@AddScore$qv", Code: nearBytes}}),
		"int AddScore() { return 0":  named("AddScore"),
		"int fn_00401000() { return": named("fn_00401000"),
	})
	args := []string{"keep", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--candidate", "cand"}
	var outb, errb bytes.Buffer
	got := run(args, &outb, &errb, c)
	out, errText := outb.String(), errb.String()
	want := matchHead + "// fn_00401000 (src: GUESS, low)\nint AddScore() { return 0; }\n"
	if got != 0 || read(t, "src/f.cpp") != want || !strings.Contains(out, "KEPT match") {
		t.Fatalf("exit %d, stdout %q, stderr %q, kept %q", got, out, errText, read(t, "src/f.cpp"))
	}
}

func TestASearchResultKeepsTheGuessedName(t *testing.T) {
	// The search writes a source without the marker, and may head it with the address name again.
	for _, fresh := range []string{openHead + "int AddScore() { return 1; }\n", openHead + "int fn_00401000() { return 1; }\n"} {
		got := withNotes(fresh, renamedSource)
		if got != openHead+"// fn_00401000 (src: GUESS, low)\nint AddScore() { return 1; }\n" {
			t.Errorf("%q", got)
		}
	}
}

func TestCleanUpRoutinesGoInFrontOfAMarker(t *testing.T) {
	got := withRoutines(renamedSource, "AddScore", []string{"// 0x00401020 MATCH flags=-3 size=3", "// SYMBOL: AddScore|cleanup:0"})
	names, err := headers.Names(got)
	if err != nil || len(names) != 1 || names[0].Name != "AddScore" {
		t.Fatalf("%+v %v:\n%s", names, err, got)
	}
}

func TestAGraftedSourceDoesNotTakeTheDonorsName(t *testing.T) {
	text, ok := graftSource(renamedSource, 0x401000, 0x402000, "-3", 10)
	if !ok || strings.Contains(text, "AddScore") || strings.Contains(text, "(src: ") || !strings.Contains(text, "fn_00402000()") {
		t.Fatalf("%v:\n%s", ok, text)
	}
}
