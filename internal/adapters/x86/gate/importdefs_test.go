package gate

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// byNumber writes a program that imports ordinals 5 and 6 of THING.dll, and returns its path.
func byNumber(t *testing.T) string {
	t.Helper()
	data := x86fixture.PEProgram(0x400000, 0x10, 0, "THING.dll", []string{"a", "b"},
		func([]uint32) []byte { return make([]byte, 0x10) })
	// the lookup table follows the two import descriptors at the start of .idata
	const lookup = 0x600 + 40
	binary.LittleEndian.PutUint32(data[lookup:], 0x80000005)
	binary.LittleEndian.PutUint32(data[lookup+4:], 0x80000006)
	return writeNamed(t, t.TempDir(), "program.exe", data)
}

// thingDLL exports ordinal 5 by number alone and ordinal 6 as Named.
func thingDLL() []byte {
	d := make([]byte, 60)
	le := binary.LittleEndian
	for at, v := range map[int]uint32{16: 5, 20: 2, 24: 1, 28: 0x20028, 32: 0x20030, 36: 0x20034, 40: 0x1000, 44: 0x1000,
		48: 0x20036} {
		le.PutUint32(d[at:], v)
	}
	le.PutUint16(d[52:], 1)
	copy(d[54:], "Named")
	data := x86fixture.PEProgramData(0x10000000, 0x10, 0, "KERNEL32.dll", nil,
		func([]uint32) []byte { return make([]byte, 0x10) }, d)
	const exportDir = 0x80 + 24 + 96
	le.PutUint32(data[exportDir:], 0x20000)
	le.PutUint32(data[exportDir+4:], uint32(len(d))) //nolint:gosec // G115: 60
	return data
}

func writeNamed(t *testing.T, dir, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestImportDefsNameTheSlotsTakenByOrdinal(t *testing.T) {
	target := byNumber(t)
	def := writeNamed(t, t.TempDir(), "thing.def", []byte("; ours\r\nLIBRARY THING\r\nEXPORTS\r\n  Hidden @5 NONAME\r\n  Named @6\r\n"))
	names, err := LoadImportDefs([]string{def}, target)
	if err != nil {
		t.Fatal(err)
	}
	slots := map[uint32]string{0x410000: "THING.dll!#5", 0x410004: "THING.dll!#7"}
	named := names.apply(slots)
	if named[0x410000] != "THING.dll!Hidden" || named[0x410004] != "THING.dll!#7" || slots[0x410000] != "THING.dll!#5" {
		t.Fatalf("named %v from %v", named, slots)
	}
	if at, ok := importAddresses(named)("__imp__Hidden@4"); !ok || at != 0x410000 {
		t.Errorf("__imp__Hidden@4 resolves to %#x, %v", at, ok)
	}
}

func TestImportDefsAreCheckedAgainstTheProgramAndTheDLL(t *testing.T) {
	for name, c := range map[string]struct{ def, dll, want string }{
		"not imported":   {"LIBRARY THING.dll\nEXPORTS\nOther @9\n", "", "does not import ordinal 9"},
		"another name":   {"LIBRARY THING.dll\nEXPORTS\nWrong @6\n", "dll", `ordinal 6 is "Named"`},
		"no library":     {"EXPORTS\nHidden @5\n", "", "line 1"},
		"not an entry":   {"LIBRARY THING\nEXPORTS\nHidden\n", "", "line 3"},
		"twice":          {"LIBRARY THING\nEXPORTS\nHidden @5\nHidden @6\n", "", "line 4"},
		"nothing in it":  {"LIBRARY THING\nEXPORTS\n", "", "no entry"},
		"the DLL agrees": {"LIBRARY THING\nEXPORTS\nHidden @5\nNamed @6\n", "dll", ""},
	} {
		t.Run(name, func(t *testing.T) {
			target := byNumber(t)
			if c.dll != "" {
				writeNamed(t, filepath.Dir(target), "Thing.DLL", thingDLL())
			}
			def := writeNamed(t, t.TempDir(), "thing.def", []byte(c.def))
			_, err := LoadImportDefs([]string{def}, target)
			if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
				t.Errorf("got %v, want %q", err, c.want)
			}
		})
	}
}
