package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// checkFixture writes a program, a function table and a one-function library into dir, and returns the common arguments.
func checkFixture(t *testing.T, dir string) []string {
	t.Helper()
	code := []byte{0x56, 0x57, 0x33, 0xc0, 0x5f, 0x5e, 0xc3, 0x90, 0x90, 0x90}
	text := bytes.Repeat([]byte{0xcc}, 0x40)
	copy(text[0x10:], code)
	files := map[string][]byte{
		"GAME.EXE": x86fixture.PE(0x400000, text), "functions.csv": []byte("address\n0x00401010\n0x00401030\n"),
		"CRT.LIB": x86fixture.COFFLibrary(x86fixture.COFFMember{Name: "a.obj",
			Data: x86fixture.COFF([]x86fixture.Func{{Name: "_second", Code: code}})}),
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"libmatch", "--target", filepath.Join(dir, "GAME.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		filepath.Join(dir, "CRT.LIB")}
}

func runCheck(t *testing.T, base []string, dir, table string, extra ...string) (int, string, string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "known.csv"), []byte(table), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append(append([]string(nil), base[:len(base)-1]...), "--check", filepath.Join(dir, "known.csv"))
	args = append(append(args, extra...), base[len(base)-1])
	var stdout, stderr bytes.Buffer
	return run(args, &stdout, &stderr, nil), stdout.String(), stderr.String()
}

func TestLibmatchCheckPassesAndCountsTheRowsOnlyTheTableHas(t *testing.T) {
	dir := t.TempDir()
	base := checkFixture(t, dir)
	got, out, errText := runCheck(t, base, dir, "# a comment\naddress,name\n0x00401010,_second\n0x00401500,_other\n")
	if got != 0 || !strings.HasPrefix(out, "OK\n") || !strings.Contains(out, "1 rows found, 1 of them in the table, 1 rows only the table has") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

func TestLibmatchCheckSaysWhichRowsDiffer(t *testing.T) {
	dir := t.TempDir()
	base := checkFixture(t, dir)
	got, out, _ := runCheck(t, base, dir, "address,name\n0x00401010,_renamed\n")
	if got != 1 || !strings.HasPrefix(out, "DIFFERENT\n") || !strings.Contains(out, "0x00401010 _second:") ||
		!strings.Contains(out, "has _renamed there") {
		t.Fatalf("another name: exit %d, stdout %q", got, out)
	}
	got, out, _ = runCheck(t, base, dir, "address,name\n0x00402000,_x\n")
	if got != 1 || !strings.Contains(out, "0x00401010 _second: ") || !strings.Contains(out, "not in ") {
		t.Fatalf("not in the table: exit %d, stdout %q", got, out)
	}
}

func TestLibmatchCheckKeepsOnlyTheRowsOfTheKindAsked(t *testing.T) {
	dir := t.TempDir()
	base := checkFixture(t, dir)
	table := "address,name,kind\n0x00401010,_second,module\n0x00401010,_second,function\n"
	if got, out, _ := runCheck(t, base, dir, table, "--check-kind", "function"); got != 0 {
		t.Fatalf("function rows: exit %d, stdout %q", got, out)
	}
	if got, out, _ := runCheck(t, base, dir, "address,name,kind\n0x00401010,_second,module\n", "--check-kind", "function"); got != 1 {
		t.Fatalf("no function row: exit %d, stdout %q", got, out)
	}
	if got, _, errText := runCheck(t, base, dir, "address,name\n0x00401010,_second\n", "--check-kind", "function"); got != 2 ||
		!strings.Contains(errText, "no kind column") {
		t.Fatalf("no kind column: exit %d, stderr %q", got, errText)
	}
}

func TestLibmatchCheckThatComparedNothingFailsAndAMissingInputIsExit2(t *testing.T) {
	dir := t.TempDir()
	base := checkFixture(t, dir)
	// A table with no start where the library function sits: libmatch finds nothing, so nothing is compared.
	if err := os.WriteFile(filepath.Join(dir, "functions.csv"), []byte("address\n0x00401030\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, out, _ := runCheck(t, base, dir, "address,name\n0x00401010,_second\n")
	if got != 1 || !strings.HasPrefix(out, "DIFFERENT\n") || !strings.Contains(out, "nothing was compared") {
		t.Fatalf("nothing found: exit %d, stdout %q", got, out)
	}
	var stdout, stderr bytes.Buffer
	args := append(append([]string(nil), base[:len(base)-1]...), "--check", filepath.Join(dir, "missing.csv"), base[len(base)-1])
	if got := run(args, &stdout, &stderr, nil); got != 2 || stderr.Len() == 0 {
		t.Fatalf("missing table: exit %d, stderr %q", got, stderr.String())
	}
}
