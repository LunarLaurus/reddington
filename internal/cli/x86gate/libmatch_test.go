package x86gate

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestLibmatchNamesTheLibraryFunctionsOfAProgramByTheirBytes(t *testing.T) {
	dir := t.TempDir()
	first := []byte{0x55, 0x8b, 0xec, 0xb8, 0, 0, 0, 0, 0x5d, 0xc3}
	second := []byte{0x56, 0x57, 0x33, 0xc0, 0x5f, 0x5e, 0xc3, 0x90, 0x90, 0x90}
	absent := bytes.Repeat([]byte{0x41}, 10)
	libraryOne := x86fixture.COFF([]x86fixture.Func{{Name: "?First@@YAXXZ", Code: first, Fixups: []int{4}}})
	libraryTwo := x86fixture.COFF([]x86fixture.Func{
		{Name: "_second", Code: second}, {Name: "_absent", Code: absent}})
	lib := x86fixture.COFFLibrary(
		x86fixture.COFFMember{Name: "first.obj", Data: libraryOne},
		x86fixture.COFFMember{Name: "a_member_with_a_long_name.obj", Data: libraryTwo})
	text := bytes.Repeat([]byte{0xcc}, 0x80)
	copy(text[0x00:], []byte{0x55, 0x8b, 0xec, 0xb8, 0x78, 0x56, 0x34, 0x12, 0x5d, 0xc3}) // the linker filled 0x12345678
	copy(text[0x20:], second)
	exe := x86fixture.PE(0x400000, text)
	table := "# Trusted functions, generated for the test\naddress,end,size,kind,name\n" +
		"0x00401000,0x0040100a,10,program,fn_a\n0x00401020,0x0040102a,10,program,fn_b\n0x00401040,0x00401050,16,program,fn_c\n"
	write := func(name string, b []byte) string {
		t.Helper()
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	exePath, tablePath, libPath := write("GAME.EXE", exe), write("functions.csv", []byte(table)), write("CRT.LIB", lib)
	out := filepath.Join(dir, "tables", "mfc_functions.csv")
	var stdout, stderr bytes.Buffer
	got := run([]string{"libmatch", "--target", exePath, "--table", tablePath, "--label", "MFC", "--write", out, libPath},
		&stdout, &stderr, nil)
	if got != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stderr %q, stdout %q", got, stderr.String(), stdout.String())
	}
	if want := "2 MFC functions\n"; !strings.HasSuffix(stdout.String(), want) {
		t.Fatalf("stdout = %q, want it to end with %q", stdout.String(), want)
	}
	table2, err := os.ReadFile(out) //nolint:gosec // G304: a file the test wrote
	if err != nil {
		t.Fatal(err)
	}
	want := "address,name\n0x00401000,?First@@YAXXZ\n0x00401020,_second\n"
	if string(table2) != want {
		t.Fatalf("table = %q, want %q", table2, want)
	}
}

func TestLibmatchWantsAProgramAndALibrary(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if got := run([]string{"libmatch"}, &stdout, &stderr, nil); got != 3 || !strings.Contains(stderr.String(), "libmatch needs") {
		t.Fatalf("exit %d, stderr %q", got, stderr.String())
	}
}

func TestLibmatchSaysWhichMembersItSkipped(t *testing.T) {
	dir := t.TempDir()
	member := x86fixture.COFFMember{Name: "junk.obj", Data: bytes.Repeat([]byte{0}, 40)}
	lib := filepath.Join(dir, "X.LIB")
	exe := filepath.Join(dir, "G.EXE")
	table := filepath.Join(dir, "functions.csv")
	for path, body := range map[string][]byte{
		lib: x86fixture.COFFLibrary(member), exe: x86fixture.PE(0x400000, bytes.Repeat([]byte{0xcc}, 0x40)),
		table: []byte("address\n0x00401000\n"),
	} {
		if err := os.WriteFile(path, body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if got := run([]string{"libmatch", "--target", exe, "--table", table, lib}, &stdout, &stderr, nil); got != 0 {
		t.Fatalf("exit %d, stderr %q", got, stderr.String())
	}
	if !strings.Contains(stderr.String(), "skipped 1 library members") || !strings.HasSuffix(stdout.String(), "0 run-time library functions\n") {
		t.Fatalf("stdout %q, stderr %q", stdout.String(), stderr.String())
	}
}

func TestLibmatchReadsAnOMFLibraryOfA32BitProgram(t *testing.T) {
	dir := t.TempDir()
	code := []byte{0x55, 0x8b, 0xec, 0xb8, 0, 0, 0, 0, 0x5d, 0xc3}
	lib := x86fixture.Library(x86fixture.OMF([]x86fixture.Func{{Name: "_strlen", Code: code, Fixups: []int{4}}}))
	text := bytes.Repeat([]byte{0xcc}, 0x40)
	copy(text[0x10:], []byte{0x55, 0x8b, 0xec, 0xb8, 0x78, 0x56, 0x34, 0x12, 0x5d, 0xc3})
	files := map[string][]byte{
		"GAME.EXE": x86fixture.PE(0x400000, text), "functions.csv": []byte("address\n0x00401010\n0x00401030\n"), "CW32.LIB": lib,
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(dir, "rtl.csv")
	var stdout, stderr bytes.Buffer
	got := run([]string{"libmatch", "--target", filepath.Join(dir, "GAME.EXE"), "--table", filepath.Join(dir, "functions.csv"),
		"--write", out, filepath.Join(dir, "CW32.LIB")}, &stdout, &stderr, nil)
	if got != 0 || stderr.Len() != 0 {
		t.Fatalf("exit %d, stderr %q, stdout %q", got, stderr.String(), stdout.String())
	}
	table, err := os.ReadFile(out) //nolint:gosec // G304: a file the test wrote
	if err != nil || string(table) != "address,name\n0x00401010,_strlen\n" {
		t.Fatalf("table = %q, err %v", table, err)
	}
}

func TestLibmapIsTheSixteenBitModeOfLibmatch(t *testing.T) {
	dir := t.TempDir()
	code := []byte{0x55, 0x8b, 0xec, 0xb8, 0x00, 0x00, 0x5d, 0xcb}
	lib := x86fixture.Library(x86fixture.OMF16(x86fixture.Module16{Name: "first", Code: code}))
	seg := bytes.Repeat([]byte{0xcc}, 32)
	copy(seg[8:], code)
	exe := x86fixture.NE([]x86fixture.NESegment{{Code: true, Data: seg}}, nil, nil, nil)
	for name, body := range map[string][]byte{"GAME.EXE": exe, "CLIB.LIB": lib} {
		if err := os.WriteFile(filepath.Join(dir, name), body, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	args := []string{"--target", filepath.Join(dir, "GAME.EXE"), "--segment", "1", "--lib", filepath.Join(dir, "CLIB.LIB")}
	var viaMap, viaMatch, stderr bytes.Buffer
	if run(append([]string{"libmap"}, args...), &viaMap, &stderr, nil) != 0 ||
		run(append([]string{"libmatch"}, args...), &viaMatch, &stderr, nil) != 0 {
		t.Fatalf("stderr %q", stderr.String())
	}
	if viaMap.String() != viaMatch.String() || !strings.Contains(viaMap.String(), "PLACED first") {
		t.Fatalf("libmap %q, libmatch %q", viaMap.String(), viaMatch.String())
	}
}
