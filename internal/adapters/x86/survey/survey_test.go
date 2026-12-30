package survey

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// program builds a PE that imports one function from dll (none when dll is empty), dated stamp and linked by linker
// major.minor, with data in its .data section (version blocks and text it names other files by).
func program(t *testing.T, dll string, stamp uint32, major, minor byte, data ...[]byte) []byte {
	t.Helper()
	var names []string
	if dll != "" {
		names = []string{"Start"}
	} else {
		dll = "KERNEL32.dll"
		names = []string{"ExitProcess"}
	}
	var blob []byte
	for _, d := range data {
		blob = append(blob, d...)
	}
	if len(blob) == 0 {
		blob = []byte{0}
	}
	pe := x86fixture.PEProgramData(0x400000, 16, 0, dll, names, func([]uint32) []byte { return make([]byte, 16) }, blob)
	binary.LittleEndian.PutUint32(pe[0x80+8:], stamp)
	pe[0x80+24+2], pe[0x80+24+3] = major, minor
	return pe
}

func folder(t *testing.T, files map[string][]byte) string {
	t.Helper()
	dir := t.TempDir()
	for name, data := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const july1998 = 899424000 // 1998-07-03 00:00:00 UTC

func gameFolder(t *testing.T) string {
	t.Helper()
	return folder(t, map[string][]byte{
		"GAME.EXE": program(t, "ENGINE.DLL", july1998, 5, 10, versionInfo32("CompanyName", "", "ProductName", "GAME"),
			[]byte("Microsoft Visual C++ Runtime Library\x00")),
		"ENGINE.DLL": program(t, "", july1998, 5, 0, []byte("HEAP.DLL\x00AfxWnd\x00Copyright (C) 1991-1997 Compuware Corporation\x00")),
		"HEAP.DLL":   program(t, "", july1998, 2, 50, versionInfo32("CompanyName", "MicroQuill Software Publishing, Inc.")),
		"LAUNCH.EXE": program(t, "", july1998, 5, 10, versionInfo32("CompanyName", "Macromedia, Inc.",
			"ProductName", "Macromedia Director"), []byte("Setup.EXE\x00GAME.EXE\x00")),
		"TOOL.EXE":      program(t, "ENGINE.DLL", july1998, 5, 0),
		"SIGVERIF.EXE":  program(t, "", july1998, 5, 0, versionInfo32("CompanyName", "Microsoft Corporation")),
		"Movies/A.AVI":  []byte("RIFF....AVI "),
		"README.TXT":    []byte("MZ is not enough to make this a program"),
		"OLD/CODEC.DLL": program(t, "", july1998, 4, 20, versionInfo32("CompanyName", "Intel Corporation")),
	})
}

func byFile(t *testing.T, mods []Module) map[string]Module {
	t.Helper()
	out := map[string]Module{}
	for _, m := range mods {
		out[m.File] = m
	}
	return out
}

func TestEveryProgramInTheFolderIsListedInPathOrder(t *testing.T) {
	mods, err := Read(gameFolder(t), "GAME.EXE")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, m := range mods {
		got = append(got, m.File)
	}
	want := "ENGINE.DLL GAME.EXE HEAP.DLL LAUNCH.EXE OLD/CODEC.DLL SIGVERIF.EXE TOOL.EXE"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %s\nwant %s", strings.Join(got, " "), want)
	}
}

func TestEachKindIsProposedByAFixedRule(t *testing.T) {
	mods, err := Read(gameFolder(t), "GAME.EXE")
	if err != nil {
		t.Fatal(err)
	}
	m := byFile(t, mods)
	for file, kind := range map[string]string{"GAME.EXE": KindBinary, "ENGINE.DLL": KindBinary, "HEAP.DLL": KindThirdParty,
		"LAUNCH.EXE": KindLauncher, "TOOL.EXE": KindUnknown, "SIGVERIF.EXE": KindSystem, "OLD/CODEC.DLL": KindThirdParty} {
		if m[file].Kind != kind {
			t.Errorf("%s: kind %q (%s), want %q", file, m[file].Kind, m[file].Why, kind)
		}
		if m[file].Why == "" {
			t.Errorf("%s: no reason given for its kind", file)
		}
	}
}

func TestTheFactsAreReadFromEachFile(t *testing.T) {
	mods, err := Read(gameFolder(t), "GAME.EXE")
	if err != nil {
		t.Fatal(err)
	}
	m := byFile(t, mods)
	game := m["GAME.EXE"]
	if game.Format != "pe" || game.Linker != "5.10" || game.Date != "1998-07-03" || game.CodeBytes != 16 ||
		game.Product != "GAME" || game.Maker != "" {
		t.Errorf("GAME.EXE: %+v", game)
	}
	if strings.Join(game.Uses, " ") != "ENGINE.DLL" {
		t.Errorf("GAME.EXE uses %v, want ENGINE.DLL", game.Uses)
	}
	if strings.Join(m["ENGINE.DLL"].Uses, " ") != "HEAP.DLL" {
		t.Errorf("ENGINE.DLL uses %v; a name held as text counts, as for a DLL loaded by name", m["ENGINE.DLL"].Uses)
	}
	if strings.Join(m["LAUNCH.EXE"].Uses, " ") != "GAME.EXE" {
		t.Errorf("LAUNCH.EXE uses %v; Setup.EXE is not in the folder", m["LAUNCH.EXE"].Uses)
	}
	if got := strings.Join(m["ENGINE.DLL"].Notices, ", "); got != "MFC, SmartHeap" {
		t.Errorf("ENGINE.DLL notices %q, want MFC, SmartHeap", got)
	}
	if got := strings.Join(game.Notices, ", "); got != "Microsoft C run-time library" {
		t.Errorf("GAME.EXE notices %q", got)
	}
}

func TestASixteenBitTargetIsRead(t *testing.T) {
	ne := x86fixture.NE([]x86fixture.NESegment{{Code: true, Data: make([]byte, 40)}, {Code: false, Data: make([]byte, 8)}},
		nil, []string{"KERNEL", "USER"}, []string{"GAMEW"})
	dir := folder(t, map[string][]byte{"GAMEW.EXE": ne,
		"LAUNCH.EXE": program(t, "", july1998, 5, 10, versionInfo32("CompanyName", "Macromedia, Inc."), []byte("GAMEW.EXE\x00"))})
	mods, err := Read(dir, "GAMEW.EXE")
	if err != nil {
		t.Fatal(err)
	}
	m := byFile(t, mods)
	if g := m["GAMEW.EXE"]; g.Format != "ne" || g.CodeBytes != 40 || g.Kind != KindBinary || len(g.Segments) != 1 ||
		g.Segments[0] != (Segment{Number: 1, Bytes: 40}) {
		t.Errorf("GAMEW.EXE: %+v", g)
	}
	if m["LAUNCH.EXE"].Kind != KindLauncher {
		t.Errorf("LAUNCH.EXE: %+v", m["LAUNCH.EXE"])
	}
}

func TestATargetThatIsNotInTheFolderIsRefused(t *testing.T) {
	if _, err := Read(gameFolder(t), "MISSING.EXE"); err == nil {
		t.Fatal("a target that is not in the folder was accepted")
	}
}
