package x86gate

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

// gBytes is a function that refers to nothing, so its own source and a library can each place it.
var gBytes = []byte{0x55, 0x8b, 0xec, 0xb8, 7, 0, 0, 0, 0x8b, 0xe5, 0x5d, 0xc3}

// callerAndCallee is a tree whose open function at 0x00401000 calls "_g" at 0x00401010, which no symbol map names.
func callerAndCallee(t *testing.T) (run func(extra ...string) (string, string), symbols string) {
	t.Helper()
	keepTree(t, map[string]string{
		"cand/a.cpp":   openHead + "int f() { return g(); }\n",
		"symbols.toml": "# names\n",
		"table.csv":    "address\n0x00401000\n0x00401010\n",
	})
	text := bytes.Repeat([]byte{0xcc}, 0x20)
	copy(text, code)
	text[4] = 8 // the call goes to 0x00401010
	copy(text[0x10:], gBytes)
	put(t, "WIDGET.EXE", string(x86fixture.PE(0x400000, text)))
	put(t, ".reddington/functions.toml", openList+
		"\n[[function]]\nname = \"ww_00401010\"\nsource = \"src/g.cpp\"\naddress = \"0x00401010\"\nsize = 12\nflags = \"-3\"\n")
	caller := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code,
		Refs: []x86fixture.Ref{{Offset: 4, Symbol: "_g", Rel: true}}}})
	callee := x86fixture.OMF([]x86fixture.Func{{Name: "_g", Code: gBytes}})
	put(t, "g.obj", string(callee))
	c := &byPath{objects: map[string][]byte{"cand/a.cpp": caller, "src/f.cpp": caller, "src/g.cpp": callee}}
	return func(extra ...string) (string, string) {
		args := append([]string{"--candidate", "cand", "--add-symbols", "--symbols", "symbols.toml"}, extra...)
		_, out, errText := runCommand(t, c, "keep", args...)
		return out, errText
	}, "symbols.toml"
}

func TestKeepAddsANameAnotherSourceProves(t *testing.T) {
	keep, symbols := callerAndCallee(t)
	put(t, "src/g.cpp", "// 0x00401010 MATCH flags=-3 size=12\nint g() { return 7; }\n")
	out, errText := keep()
	if !strings.Contains(out, "ADDED _g 0x00401010") || !strings.Contains(read(t, symbols), "# proof: src/g.cpp is SAME") ||
		!strings.HasPrefix(read(t, "src/f.cpp"), matchHead) {
		t.Fatalf("stdout %q, stderr %q, symbols %q", out, errText, read(t, symbols))
	}
}

func TestKeepAddsANameALibraryPlaces(t *testing.T) {
	keep, symbols := callerAndCallee(t)
	out, errText := keep("--lib", "g.obj", "--table", "table.csv")
	if !strings.Contains(out, "ADDED _g 0x00401010") || !strings.Contains(read(t, symbols), "a library places it") ||
		!strings.HasPrefix(read(t, "src/f.cpp"), matchHead) {
		t.Fatalf("stdout %q, stderr %q, symbols %q", out, errText, read(t, symbols))
	}
}

func TestKeepAddsNoNameItCannotProve(t *testing.T) {
	keep, symbols := callerAndCallee(t)
	out, errText := keep()
	if !strings.Contains(out, "SUGGEST _g 0x00401010") || read(t, symbols) != "# names\n" ||
		strings.Contains(read(t, "src/f.cpp"), " MATCH ") {
		t.Fatalf("stdout %q, stderr %q, symbols %q, kept %q", out, errText, read(t, symbols), read(t, "src/f.cpp"))
	}
}

func TestUnjumpRewritesOnlyASourceWithAGotoToLose(t *testing.T) {
	const lead = "// 0x00401000 OPEN flags=-3 size=10\n"
	jumping := lead + "int f(int a, int b)\n{\n    if (!a) goto L;\n    g();\nL:\n    return b;\n}\n"
	plain := lead + "int f(int a, int b)\n{\n    return b;\n}\n"
	keepTree(t, map[string]string{"cand/a.cpp": jumping, "cand/b.cpp": plain, "cand/c.cpp": "int x;\n"})
	var out, errb bytes.Buffer
	if got := run([]string{"unjump", "--candidate", "cand"}, &out, &errb, nil); got != 0 {
		t.Fatalf("exit %d, stderr %q", got, errb.String())
	}
	a := read(t, "cand/a.cpp")
	if !strings.HasPrefix(a, lead) || strings.Contains(a, "goto") || !strings.Contains(a, "g();") {
		t.Errorf("rewritten to %q\n%s", a, out.String())
	}
	if read(t, "cand/b.cpp") != plain || !strings.Contains(out.String(), "cand/b.cpp: 0 goto to 0") ||
		!strings.Contains(out.String(), "cand/c.cpp: not read") {
		t.Errorf("stdout %q", out.String())
	}
	if got := run([]string{"unjump"}, &out, &errb, nil); got == 0 {
		t.Error("unjump with no source was accepted")
	}
}

func TestSimilarRunsFindsSharedCodeAndGraftsTheDonor(t *testing.T) {
	// push ebp; mov ebp, esp; mov eax, 7; add eax, eax; pop ebp; ret
	shared := []byte{0x55, 0x8b, 0xec, 0xb8, 7, 0, 0, 0, 0x03, 0xc0, 0x5d, 0xc3}
	keepTree(t, map[string]string{
		"src/a.cpp": "// 0x00401000 MATCH flags=-3 size=12\nint fn_00401000() { return 14; }\n",
		"src/b.cpp": "// 0x00401020 OPEN flags=-3 size=12\nint fn_00401020() { return 0; }\n",
		"table.csv": "address,size\n0x00401000,12\n0x00401020,12\n",
	})
	text := bytes.Repeat([]byte{0xcc}, 0x30)
	copy(text, shared)
	copy(text[0x20:], shared)
	put(t, "WIDGET.EXE", string(x86fixture.PE(0x400000, text)))
	put(t, ".reddington/functions.toml",
		"[[function]]\nname = \"a\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 12\n"+
			"\n[[function]]\nname = \"b\"\nsource = \"src/b.cpp\"\naddress = \"0x00401020\"\nsize = 12\n")
	args := []string{"similar", "--target", "WIDGET.EXE", "--table", "table.csv", "--functions", ".reddington/functions.toml",
		"--out", "runs.csv", "--graft", "grafts"}
	var out, errb bytes.Buffer
	if got := run(args, &out, &errb, nil); got == 0 {
		t.Error("--graft without --runs was accepted")
	}
	out.Reset()
	errb.Reset()
	if got := run(append(args, "--runs", "5"), &out, &errb, nil); got != 0 {
		t.Fatalf("exit %d, stderr %q", got, errb.String())
	}
	if report := read(t, "runs.csv"); !strings.Contains(report, "0x00401020,0,12,6,0x00401000,0,MATCH,exact,") {
		t.Errorf("report %q\n%s", report, out.String())
	}
	graft := read(t, "grafts/00401020_1_from_00401000.cpp")
	if !strings.HasPrefix(graft, "// 0x00401020 OPEN flags=-3 size=12\n") || !strings.Contains(graft, "fn_00401020() { return 14; }") {
		t.Errorf("graft %q", graft)
	}
}

// writesObject is a compiler that writes one object whatever it is asked to compile.
type writesObject []byte

func (w writesObject) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	for _, a := range args {
		out, ok := strings.CutPrefix(a, "/Fo")
		if !ok {
			out, ok = strings.CutPrefix(a, "-o")
		}
		if ok {
			return nil, os.WriteFile(out, w, 0o600)
		}
	}
	return nil, os.ErrInvalid
}

// withCleanups is a COFF object as Visual C++ writes a function with an exception frame: the function in .text, pushing
// the handler's label, and in .text$x one unwind routine ("pop ecx; ret") followed by the handler.
func withCleanups() []byte {
	parent := []byte{0x6a, 0xff, 0x68, 0, 0, 0, 0, 0xc3}
	routines := []byte{0x59, 0xc3, 0xb8, 0, 0, 0, 0, 0xe9, 0, 0, 0, 0}
	const header, section, reloc = 20, 40, 10
	rawParent := header + 2*section
	rawRoutines := rawParent + len(parent)
	relocs := rawRoutines + len(routines)
	symbols := relocs + reloc
	var b bytes.Buffer
	w := func(values ...any) {
		for _, v := range values {
			_ = binary.Write(&b, binary.LittleEndian, v)
		}
	}
	name := func(s string) {
		var n [8]byte
		copy(n[:], s)
		b.Write(n[:])
	}
	w(uint16(0x14c), uint16(2), uint32(0), uint32(symbols), uint32(2), uint16(0), uint16(0))
	name(".text")
	w(uint32(0), uint32(0), uint32(len(parent)), uint32(rawParent), uint32(relocs), uint32(0), uint16(1), uint16(0),
		uint32(0x60000020))
	name(".text$x")
	w(uint32(0), uint32(0), uint32(len(routines)), uint32(rawRoutines), uint32(0), uint32(0), uint16(0), uint16(0),
		uint32(0x60000020))
	b.Write(parent)
	b.Write(routines)
	w(uint32(3), uint32(1), uint16(6))                       // DIR32 at byte 3 of .text, to the label
	w(uint32(0), uint32(4))                                  // the function's name is in the string table
	w(uint32(0), int16(1), uint16(0x20), uint8(2), uint8(0)) // external, a function, in .text
	name("$L1")
	w(uint32(2), int16(2), uint16(0), uint8(3), uint8(0)) // the handler's label in .text$x
	const function = "?f@@YAXXZ\x00"
	w(uint32(4 + len(function)))
	b.WriteString(function)
	return b.Bytes()
}

// cleanupProgram is the target of withCleanups: the function, the unwind routine, the handler, and the tables the
// handler names.
func cleanupProgram() []byte {
	text := bytes.Repeat([]byte{0xcc}, 0x40)
	copy(text, []byte{0x6a, 0xff, 0x68, 0x12, 0x10, 0x40, 0, 0xc3})
	copy(text[0x10:], []byte{0x59, 0xc3, 0xb8, 0x20, 0x10, 0x40, 0, 0xe9, 0, 0, 0, 0})
	for at, v := range map[int]uint32{0x20: 0x19930520, 0x24: 1, 0x28: 0x401030, 0x30: 0xffffffff, 0x34: 0x401010} {
		binary.LittleEndian.PutUint32(text[at:], v)
	}
	return x86fixture.PE(0x400000, text)
}

func TestCleanupsHeadsOnlyTheRoutinesThatAreSame(t *testing.T) {
	const source = "// 0x00401000 MATCH flags=/O2 size=8\nvoid f() {}\n"
	keepTree(t, map[string]string{"src/f.cpp": source})
	put(t, "WIDGET.EXE", string(cleanupProgram()))
	put(t, ".reddington/functions.toml",
		"[[function]]\nname = \"ww_00401000\"\nsymbol = \"?f@@YAXXZ\"\nsource = \"src/f.cpp\"\naddress = \"0x00401000\"\n"+
			"size = 8\nflags = \"/O2\"\n")
	args := []string{"cleanups", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--obj-format", "coff", "--candidate", "src"}
	want := "// 0x00401000 MATCH flags=/O2 size=8\n// SYMBOL: ?f@@YAXXZ\n\n" +
		"// 0x00401010 MATCH flags=/O2 size=2\n// SYMBOL: ?f@@YAXXZ|cleanup:0\nvoid f() {}\n"
	for _, added := range []string{"1 clean-up routines added to 1 sources", "0 clean-up routines added to 0 sources"} {
		var out, errb bytes.Buffer
		if got := run(args, &out, &errb, writesObject(withCleanups())); got != 0 {
			t.Fatalf("exit %d, stdout %q, stderr %q", got, out.String(), errb.String())
		}
		// The handler's routine refers to tables the object does not hold, so it is not SAME and gets no header.
		if !strings.Contains(out.String(), added) || read(t, "src/f.cpp") != want {
			t.Fatalf("stdout %q, source %q", out.String(), read(t, "src/f.cpp"))
		}
	}
}
