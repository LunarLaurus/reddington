package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

// classesFixture writes a synthetic program with one class, Shape, whose exported functions are a getter, a setter and
// a store of a constant.
func classesFixture(t *testing.T) (dir string, args []string) {
	t.Helper()
	dir = t.TempDir()
	text := bytes.Repeat([]byte{0xCC}, 0x80)
	// GetSides: mov eax,[ecx+4]; ret
	copy(text[0x00:], []byte{0x8B, 0x41, 0x04, 0xC3})
	// SetSides(int): mov eax,[esp+4]; mov [ecx+4],eax; ret 4
	copy(text[0x10:], []byte{0x8B, 0x44, 0x24, 0x04, 0x89, 0x41, 0x04, 0xC2, 0x04, 0x00})
	// Reset: mov dword [ecx+8],7; ret
	copy(text[0x30:], []byte{0xC7, 0x41, 0x08, 0x07, 0x00, 0x00, 0x00, 0xC3})
	exe := x86fixture.PEWithExports(0x400000, text, nil, []x86fixture.ExportEntry{
		{Name: "?GetSides@Shape@@QBEHXZ", VA: 0x401000},
		{Name: "?SetSides@Shape@@QAEXH@Z", VA: 0x401010},
		{Name: "?Reset@Shape@@QAEXXZ", VA: 0x401030},
	})
	if err := os.WriteFile(filepath.Join(dir, "T.EXE"), exe, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, []string{"classes", "--target", filepath.Join(dir, "T.EXE"), "--out", filepath.Join(dir, "out"),
		"--include-prefix", "ds"}
}

func TestClassesWritesOneHeaderPerClassAndTheTables(t *testing.T) {
	dir, args := classesFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	for _, want := range []string{
		"classes: 1 (members read for 1, a size for 0, bases for 0, a virtual table for 0), 2 members, " +
			"0 conflicts (0 of size)",
		"exports: 3, decorated 3, not read 0; member functions scanned: 3; headers: 1",
		"operator new: not named, and no function looks like it; no size was read",
	} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("stdout lacks %q:\n%s", want, stdout.String())
		}
	}
	header, err := os.ReadFile(filepath.Join(dir, "out", "include", "ds", "Shape.h"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"class Shape", "int m_Sides;", "int f8;", "int GetSides() const;",
		"void SetSides(int);"} {
		if !strings.Contains(string(header), want) {
			t.Errorf("header lacks %q:\n%s", want, header)
		}
	}
	table, _ := os.ReadFile(filepath.Join(dir, "out", "classes.csv"))
	if !strings.Contains(string(table), "Shape,2,,,,,0,3,3,0,include/ds/Shape.h") {
		t.Errorf("classes.csv:\n%s", table)
	}
	for _, name := range []string{"methods.csv", "conflicts.csv", "newsites.csv"} {
		if _, err := os.Stat(filepath.Join(dir, "out", name)); err != nil {
			t.Error(err)
		}
	}
}

func TestClassesRefusesAFolderThatExistsAndAnUnreadableCompiler(t *testing.T) {
	dir, args := classesFixture(t)
	if err := os.Mkdir(filepath.Join(dir, "out"), 0o750); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 3 || !strings.Contains(stderr.String(), "exists") {
		t.Errorf("exit %d: %s", c, stderr.String())
	}
	stderr.Reset()
	args[4] = filepath.Join(dir, "other")
	if c := run(append(args, "--compiler", "borland-4.52"), &stdout, &stderr, gate.ExecRunner{}); c != 3 ||
		!strings.Contains(stderr.String(), "Borland reader is not written") {
		t.Errorf("exit %d: %s", c, stderr.String())
	}
	stderr.Reset()
	if c := run(append(args, "--include-prefix", "../x"), &stdout, &stderr, gate.ExecRunner{}); c != 3 {
		t.Errorf("a prefix that leaves the folder was accepted: exit %d", c)
	}
}

func TestSeedsDraftsAClassMemberAgainstItsHeader(t *testing.T) {
	dir, args := classesFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	list := filepath.Join(dir, "functions.toml")
	if err := os.WriteFile(list, []byte("[[function]]\nname = \"fn_00402000\"\nsource = \"src/fn_00402000.cpp\"\n"+
		"address = \"0x00402000\"\nsize = 4\nflags = \"/O1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	methods := filepath.Join(dir, "out", "methods.csv")
	stdout.Reset()
	seeds := []string{"seeds", "--target", filepath.Join(dir, "T.EXE"), "--table", methods, "--functions", list,
		"--out", filepath.Join(dir, "drafts"), "--classes", methods, "--flags", "/O1"}
	if c := run(seeds, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	got, err := os.ReadFile(filepath.Join(dir, "drafts", "fn_00401000.cpp"))
	if err != nil {
		t.Fatal(err)
	}
	want := "// 0x00401000 MATCH flags=/O1 size=4\n#include \"ds/Shape.h\"\n\n" +
		"int Shape::GetSides() const\n{\n    return m_Sides;\n}\n"
	if string(got) != want {
		t.Errorf("draft:\n%s\nwant\n%s", got, want)
	}
	reset, _ := os.ReadFile(filepath.Join(dir, "drafts", "fn_00401030.cpp"))
	if !strings.Contains(string(reset), "void Shape::Reset()\n{\n    f8 = 7;\n}") {
		t.Errorf("store draft:\n%s", reset)
	}
	// The ordinary candidates follow the draft, so the next round still has a form to try.
	next := append(append([]string(nil), seeds[:len(seeds)-6]...), "--out", filepath.Join(dir, "next"), "--classes",
		methods, "--flags", "/O1", "--round", "1")
	if c := run(next, &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	later, _ := os.ReadFile(filepath.Join(dir, "next", "fn_00401000.cpp"))
	if !strings.Contains(string(later), "struct S") || strings.Contains(string(later), "#include") {
		t.Errorf("round 1 is not the ordinary candidate:\n%s", later)
	}
	// Without --classes the same function is the ordinary struct candidate.
	plain := append([]string(nil), seeds[:len(seeds)-4]...)
	plain[len(plain)-1] = filepath.Join(dir, "plain")
	if c := run(append(plain, "--flags", "/O1"), &stdout, &stderr, gate.ExecRunner{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	ordinary, _ := os.ReadFile(filepath.Join(dir, "plain", "fn_00401000.cpp"))
	if !strings.Contains(string(ordinary), "struct S") || strings.Contains(string(ordinary), "#include") {
		t.Errorf("ordinary candidate:\n%s", ordinary)
	}
}
