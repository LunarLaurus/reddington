package relink

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/omf"
)

const (
	base      = 0x400000
	textVA    = base + 0x1000
	dataVA    = base + 0x2000
	textSize  = 0x40
	dataSize  = 0x10
	funcA     = textVA + 0x00
	funcB     = textVA + 0x20
	variable  = dataVA + 0x08
	subsystem = 4
)

// program is a synthetic image: a function A that loads a variable and calls a function B, and .reloc for the load.
func program(t *testing.T) []byte {
	t.Helper()
	le := binary.LittleEndian
	text := make([]byte, textSize)
	copy(text, []byte{0xa1, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3}) // mov eax,[variable]; call B; ret
	le.PutUint32(text[1:], variable)
	le.PutUint32(text[6:], funcB-(funcA+10))
	text[0x20] = 0xc3
	data := make([]byte, dataSize)
	data[8] = 7
	reloc := le.AppendUint32(nil, 0x1000)
	reloc = le.AppendUint32(reloc, 12)
	reloc = le.AppendUint16(reloc, 3<<12|1)
	reloc = le.AppendUint16(reloc, 0)

	d := make([]byte, 0x800)
	d[0], d[1] = 'M', 'Z'
	le.PutUint32(d[0x3c:], 0x80)
	copy(d[0x80:], "PE\x00\x00")
	le.PutUint16(d[0x84:], 0x14c)
	le.PutUint16(d[0x86:], 3)
	le.PutUint16(d[0x94:], 0xe0)
	opt := d[0x98:]
	le.PutUint16(opt, 0x10b)
	le.PutUint32(opt[28:], base)
	le.PutUint32(opt[32:], 0x1000)
	le.PutUint16(opt[48:], subsystem)
	le.PutUint32(opt[92:], 16)
	le.PutUint32(opt[96+5*8:], 0x3000)
	le.PutUint32(opt[96+5*8+4:], uint32(len(reloc)))
	table := d[0x98+0xe0:]
	section := func(i int, name string, rva, size, raw uint32, flags uint32) {
		h := table[40*i:]
		copy(h, name)
		le.PutUint32(h[8:], size)
		le.PutUint32(h[12:], rva)
		le.PutUint32(h[16:], size)
		le.PutUint32(h[20:], raw)
		le.PutUint32(h[36:], flags)
	}
	section(0, ".text", 0x1000, textSize, 0x200, 0x60000020)
	section(1, ".data", 0x2000, dataSize, 0x400, 0xc0000040)
	section(2, ".reloc", 0x3000, uint32(len(reloc)), 0x600, 0x42000040)
	copy(d[0x200:], text)
	copy(d[0x400:], data)
	copy(d[0x600:], reloc)
	return d
}

func config() Config {
	c := Config{Image: "prog.exe", Def: "NAME PROG", Areas: map[string]Span{
		"code": {textVA, textVA + textSize}, "data": {dataVA, dataVA + dataSize}, "init": {dataVA + dataSize, dataVA + dataSize},
		"exit": {dataVA + dataSize, dataVA + dataSize}, "const": {dataVA + dataSize, dataVA + dataSize},
		"bss": {dataVA + dataSize, dataVA + dataSize},
	}}
	c.Export.Name, c.Export.Address = "__Export", funcA+4
	return c
}

// compiled is the object a compiler would write for function A, calling the function called callee.
func compiled(t *testing.T, opcode byte, callee string) *object.Object {
	t.Helper()
	code := []byte{opcode, 0, 0, 0, 0, 0xe8, 0, 0, 0, 0, 0xc3}
	raw := slices.Concat(
		theadr("a.cpp"), lnames("", "_TEXT", "CODE"), segdef(uint32(len(code)), 2, 3),
		extdef([]string{"_g_00402008", callee}), pubdef(1, []public{{"@fn_00401000$qv", 0}}), ledata(1, 0, code),
		fixupp([]fixup{{at: 1, external: true, target: 1}, {at: 6, relative: true, external: true, target: 2}}),
		modend(false),
	)
	o, err := omf.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return o
}

type run struct {
	opts  Options
	tools Toolset
	dir   string
}

// fixture is a project of one source claiming function A. The linker writes what linked gives.
func fixture(t *testing.T, o *object.Object, linked func([]byte) []byte) run {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "a.cpp"), []byte("// 0x00401000 MATCH size=11\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	target := program(t)
	return run{
		dir:  root,
		opts: Options{Root: root, Config: config(), Target: target, Sources: []string{"src/a.cpp"}, Out: "build/relink"},
		tools: Toolset{
			Compile: func(context.Context, string) (*object.Object, error) { return o, nil },
			Link: func(_ context.Context, dir string) (string, error) {
				return "", os.WriteFile(filepath.Join(dir, "prog.exe"), linked(bytes.Clone(target)), 0o600)
			},
			LinkerLibDir: `C:\LIB`,
		},
	}
}

func text(r Result) string { return strings.Join(r.Lines, "\n") }

func TestAnIdenticalLinkAndItsObjects(t *testing.T) {
	f := fixture(t, compiled(t, 0xa1, "@fn_00401020$qv"), func(d []byte) []byte { return d })
	got, err := Run(context.Background(), f.opts, f.tools)
	if err != nil || !got.OK || !strings.HasPrefix(got.Lines[0], "IDENTICAL 2048 bytes") {
		t.Fatalf("%v %v", got.Lines, err)
	}
	if !strings.Contains(text(got), "1 files, 1 functions, 11 bytes of code") {
		t.Error(text(got))
	}
	out := filepath.Join(f.dir, "build", "relink")
	rsp, err := os.ReadFile(filepath.Join(out, "link.rsp"))
	if err != nil || !strings.HasPrefix(string(rsp), `/Tpe /aa /c /m /s /Gm -LC:\LIB +`) ||
		!strings.Contains(string(rsp), ",prog.exe,prog.map,import32.lib,prog.def,prog.res") {
		t.Errorf("%q %v", rsp, err)
	}
	// Every object written is one the object reader accepts, and the names are defined where they stand.
	publics := map[string]bool{}
	objects, err := filepath.Glob(filepath.Join(out, "*.obj"))
	if err != nil || len(objects) < 4 {
		t.Fatalf("%v %v", objects, err)
	}
	for _, path := range objects {
		raw, err := os.ReadFile(path) //nolint:gosec // G304: the test's own output
		if err != nil {
			t.Fatal(err)
		}
		o, err := omf.Parse(raw)
		if err != nil {
			t.Fatalf("%s: %v", filepath.Base(path), err)
		}
		for _, p := range o.Publics {
			publics[p.Name] = true
		}
	}
	for _, name := range []string{"_g_00402008", "@fn_00401020$qv", "__Export"} {
		if !publics[name] {
			t.Errorf("%s is not defined: %v", name, publics)
		}
	}
}

func TestALinkThatDiffersSaysWhere(t *testing.T) {
	f := fixture(t, compiled(t, 0xa1, "@fn_00401020$qv"), func(d []byte) []byte {
		d[0x200+6]++ // the call inside function A
		return d
	})
	got, err := Run(context.Background(), f.opts, f.tools)
	if err != nil || got.OK || !strings.HasPrefix(got.Lines[0], "DIFF 0x00401000 @fn_00401000$qv (src/a.cpp): it uses @fn_00401020$qv") {
		t.Fatalf("%v %v", got.Lines, err)
	}
}

func TestOtherBytesLeaveTheFileOut(t *testing.T) {
	f := fixture(t, compiled(t, 0xa3, "@fn_00401020$qv"), func(d []byte) []byte { return d })
	got, err := Run(context.Background(), f.opts, f.tools)
	if err != nil || got.OK || !strings.HasPrefix(got.Lines[0], "DIFF src/a.cpp does not give the bytes at 0x00401000") {
		t.Fatalf("%v %v", got.Lines, err)
	}
	if !strings.Contains(text(got), "without the files that were left out the exe is IDENTICAL") {
		t.Error(text(got))
	}
}

func TestSourceOnlyRefusesACallToAnotherFunction(t *testing.T) {
	for callee, want := range map[string]string{"@fn_00401020$qv": "SOURCE-OK", "@fn_00401030$qv": "DIFF 0x00401000"} {
		f := fixture(t, compiled(t, 0xa1, callee), func(d []byte) []byte { return d })
		f.opts.OnlySource = true
		got, err := Run(context.Background(), f.opts, f.tools)
		if err != nil || got.OK != (want == "SOURCE-OK") || !strings.HasPrefix(got.Lines[0], want) {
			t.Errorf("%s: %v %v", callee, got.Lines, err)
		}
	}
}

func TestSourceOnlyLooksUpTheNamesOfASecondCopy(t *testing.T) {
	for callee, want := range map[string]string{"_fn_00401020": "SOURCE-OK", "_fn_00401030": "DIFF 0x00401000"} {
		first, second := compiled(t, 0xa1, "@fn_00401020$qv"), compiled(t, 0xa1, callee)
		f := fixture(t, first, func(d []byte) []byte { return d })
		err := os.WriteFile(filepath.Join(f.dir, "src", "b.cpp"), []byte("// 0x00401000 MATCH size=11\n"), 0o600)
		if err != nil {
			t.Fatal(err)
		}
		f.opts.Sources, f.opts.OnlySource = []string{"src/a.cpp", "src/b.cpp"}, true
		f.tools.Compile = func(_ context.Context, path string) (*object.Object, error) {
			if strings.HasSuffix(path, "b.cpp") {
				return second, nil
			}
			return first, nil
		}
		got, err := Run(context.Background(), f.opts, f.tools)
		if err != nil || got.OK != (want == "SOURCE-OK") || !strings.HasPrefix(got.Lines[0], want) {
			t.Errorf("%s: %v %v", callee, got.Lines, err)
		}
	}
}

func TestARunThatStopsBeforeTheLinkerLeavesTheFolder(t *testing.T) {
	f := fixture(t, compiled(t, 0xa1, "@fn_00401020$qv"), func(d []byte) []byte { return d })
	f.opts.WithLibrary, f.tools.LibDir = true, t.TempDir()
	if _, err := Run(context.Background(), f.opts, f.tools); err == nil {
		t.Fatal("a library that is not there was accepted")
	}
	f.opts.WithLibrary = false
	if got, err := Run(context.Background(), f.opts, f.tools); err != nil || !got.OK {
		t.Fatalf("%v %v", got.Lines, err)
	}
}

func TestALintFaultLeavesTheFileOutBeforeItIsCompiled(t *testing.T) {
	f := fixture(t, nil, func(d []byte) []byte { return d })
	f.tools.Lint = func(string) (string, error) { return "src/a.cpp line 1: inline assembly", nil }
	got, err := Run(context.Background(), f.opts, f.tools)
	if err != nil || got.OK || got.Lines[0] != "DIFF src/a.cpp line 1: inline assembly" {
		t.Fatalf("%v %v", got.Lines, err)
	}
}

func TestAFolderWithOtherFilesIsNotReplaced(t *testing.T) {
	f := fixture(t, compiled(t, 0xa1, "@fn_00401020$qv"), func(d []byte) []byte { return d })
	f.opts.Out = "src"
	if _, err := Run(context.Background(), f.opts, f.tools); err == nil || !strings.Contains(err.Error(), "holds other files") {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(f.dir, "src", "a.cpp")); err != nil {
		t.Fatal(err)
	}
}

func TestAFileNamedAsTheFolderIsNotRemoved(t *testing.T) {
	f := fixture(t, compiled(t, 0xa1, "@fn_00401020$qv"), func(d []byte) []byte { return d })
	f.opts.Out = "src/a.cpp"
	if _, err := Run(context.Background(), f.opts, f.tools); err == nil || !strings.Contains(err.Error(), "is a file") {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(f.dir, "src", "a.cpp")); err != nil || !st.Mode().IsRegular() {
		t.Fatal(st, err)
	}
}

func TestResourceFileAndLibraryPatch(t *testing.T) {
	res := resFile([]resource{{kind: []byte{0xff, 0xff, 3, 0}, name: []byte{'A', 0, 0, 0}, language: 0x409, data: []byte{1, 2, 3}}})
	if len(res)%4 != 0 || len(res) != 32+36 || res[32] != 3 || namedText(res[40:44]) != "#3" || namedText([]byte{'A', 0, 0, 0}) != "A" {
		t.Errorf("%d % x", len(res), res)
	}
	library := []byte("....\x08vdel.cpp....\x01\x02\x03....")
	got, err := patched(library, []Patch{{Module: "vdel.cpp", Old: "010203", New: "030201"}})
	if err != nil || !bytes.Contains(got, []byte{3, 2, 1}) || bytes.Contains(got, []byte{1, 2, 3}) {
		t.Errorf("%q %v", got, err)
	}
	for _, p := range []Patch{{"other.cpp", "010203", "030201"}, {"vdel.cpp", "01", "0101"}} {
		if _, err := patched(library, []Patch{p}); err == nil {
			t.Errorf("%+v was applied", p)
		}
	}
}

func TestConfigIsChecked(t *testing.T) {
	good := "image = \"p.exe\"\n"
	for _, k := range []string{"code", "data", "init", "exit", "const", "bss"} {
		good += "[areas." + k + "]\nstart = 0x401000\nend = 0x401000\n"
	}
	if _, err := ParseConfig([]byte(good)); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{
		strings.Replace(good, "p.exe", "P.EXE", 1), strings.Replace(good, "[areas.bss]", "[areas.more]", 1),
		good + "unknown = 1\n",
	} {
		if _, err := ParseConfig([]byte(bad)); err == nil {
			t.Errorf("accepted: %s", bad)
		}
	}
}

func TestZerosThatFillASegmentAreNoData(t *testing.T) {
	ours := []byte("ab\x00\x00\x00\x00\x00\x00")[:6]
	theirs := []byte("ab\x00XYZ")
	if n := withoutFilling(ours, 8, theirs); n != 3 {
		t.Error(n)
	}
	if n := withoutFilling(ours, 7, theirs); n != 6 {
		t.Error(n)
	}
}
