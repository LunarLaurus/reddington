package x86gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
	"reddington/internal/permute"
)

// copyStub is a compiler that keeps a needless copy: a source with a second local loads it, one without does not.
type copyStub struct{}

var copySpace = regexp.MustCompile(`(?s)namespace (v\d+) \{\n(.*?)\n\}\n+\}`)

func (copyStub) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	src, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return nil, err
	}
	code := func(text string) []byte {
		if strings.Contains(text, "v1") || !strings.Contains(text, "return a->f8;") {
			return []byte{0x8b, 0x49, 0x08, 0x8b, 0xc1, 0xc3}
		}
		return []byte{0x8b, 0x41, 0x08, 0xc3}
	}
	var funcs []x86fixture.Func
	for _, m := range copySpace.FindAllStringSubmatch(string(src), -1) {
		funcs = append(funcs, x86fixture.Func{Name: "?fn_00401010@" + m[1] + "@@YAHXZ", Code: code(m[2])})
	}
	if len(funcs) == 0 {
		funcs = append(funcs, x86fixture.Func{Name: "?fn_00401010@@YAHXZ", Code: code(string(src))})
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "/Fo"); ok {
			return nil, os.WriteFile(p, x86fixture.COFF(funcs), 0o600)
		}
	}
	return nil, errors.New("no /Fo argument")
}

func searchFixture(t *testing.T) []string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	code := bytes.Repeat([]byte{0x90}, 0x60)
	copy(code[0x10:], []byte{0x8b, 0x41, 0x08, 0xc3})
	copy(code[0x20:], []byte{0x33, 0xc0, 0x40, 0x40, 0xc3})
	entry := func(name, addr, size string) string {
		return "[[function]]\nname = \"" + name + "\"\nsource = \"src/" + name + ".cpp\"\naddress = \"" + addr + "\"\nsize = " + size +
			"\nflags = \"/O2\"\nsymbol = \"fn_" + addr[2:] + "\"\n"
	}
	draft := "// 0x00401010 OPEN flags=/O2 size=4\n// OPEN: byte 1 differs.\nstruct S1 { int unk0; int unk4; int f8; };\n\n" +
		"int fn_00401010(S1 *a)\n{\n    int v0;\n    int v1;\n\n    v0 = a->f8;\n    v1 = v0;\n    return v1;\n}\n"
	files := map[string]string{
		"src/c_00401010.cpp": draft,
		"src/c_00401020.cpp": "int a(void) { return 1; }\nint b(void) { return 2; }\n",
		"f.toml":             entry("c_00401010", "0x00401010", "4") + entry("c_00401020", "0x00401020", "5"),
		"T.EXE":              string(x86fixture.PE(0x400000, code)),
	}
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return []string{"search", "--target", "T.EXE", "--functions", "f.toml", "--compiler-dir", "cc", "--obj-format", "coff", "--out", "out"}
}

func TestSearchAcceptsWhatTheGateAccepts(t *testing.T) {
	args := searchFixture(t)
	dir, _ := os.Getwd()
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, copyStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	for _, want := range []string{"c_00401010 0x00401010 4 SAME 4 bytes at 0x00401010 (resolved 0, masked 0); distance",
		"c_00401020 0x00401020 5 REFUSED source not understood: line 2: a second function", "2 functions searched: 1 SAME, 1 still open\n"} {
		if !strings.Contains(stdout.String(), want) {
			t.Errorf("no %q in\n%s", want, stdout.String())
		}
	}
	got, err := os.ReadFile("out/accepted/c_00401010.cpp")
	// The stand-in compiler does not look at types, so chance decides them.
	want := regexp.MustCompile(`^// 0x00401010 MATCH flags=/O2 size=4\nstruct S1 \{ int unk0; int unk4; [a-z ]+ f8; \};\n\n[a-z ]+ fn_00401010\(S1 \*a\)\n\{\n    return a->f8;\n\}\n$`)
	if err != nil || !want.Match(got) {
		t.Errorf("accepted source (%v):\n%s", err, got)
	}
	if report, err := os.ReadFile("out/search.csv"); err != nil || !strings.Contains(string(report), "0x00401010,4,SAME,") ||
		!strings.Contains(string(report), ",/O2,accepted/c_00401010.cpp,\n") {
		t.Errorf("report (%v):\n%s", err, report)
	}
	if table, err := os.ReadFile("out/rewrites.csv"); err != nil || !strings.HasPrefix(string(table), "rewrite,tried,nearer,kept\n") {
		t.Errorf("table of rewrites (%v):\n%s", err, table)
	}
	if got := rewritesTable(map[string]permute.Record{"a": {Tried: 10, Nearer: 1}, "b": {Tried: 3, Nearer: 1, Kept: 1}}); got != "rewrite,tried,nearer,kept\nb,3,1,1\na,10,1,0\n" {
		t.Errorf("rewritesTable: %s", got)
	}
	if _, err := os.Stat("out/work"); err == nil {
		t.Error("the scratch folder was left behind")
	}
	if wd, _ := os.Getwd(); wd != dir {
		t.Errorf("left the working directory at %s", wd)
	}
	if c := run(args, &stdout, &stderr, copyStub{}); c != 3 {
		t.Errorf("an existing --out: exit %d, want 3", c)
	}
}

func TestSearchTakesItsShard(t *testing.T) {
	args := searchFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(append(args, "--shard", "1/2"), &stdout, &stderr, copyStub{}); c != 0 || !strings.Contains(stdout.String(), "1 functions searched: 0 SAME, 1 still open") {
		t.Errorf("exit %d: %s%s", c, stdout.String(), stderr.String())
	}
	for _, bad := range []string{"2/2", "1", "-1/2", "a/b", "0/0"} {
		if c := run(append(args[:len(args)-1:len(args)-1], "out2", "--shard", bad), &stdout, &stderr, copyStub{}); c != 3 {
			t.Errorf("--shard %s: exit %d, want 3", bad, c)
		}
	}
	for _, extra := range [][]string{{"--max-masked", "4"}, {"--tries", "0"}, {"--include-dir", "inc"}} {
		if c := run(append(append(args[:len(args)-1:len(args)-1], "out3"), extra...), &stdout, &stderr, copyStub{}); c != 3 {
			t.Errorf("%v: exit %d, want 3", extra, c)
		}
	}
}

// A held address range is not worked on.
func TestSearchLeavesHeldAddressRangesAlone(t *testing.T) {
	args := searchFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(append(args, "--hold", "0x401010-0x401020"), &stdout, &stderr, copyStub{}); c != 0 ||
		strings.Contains(stdout.String(), "c_00401010") || !strings.Contains(stdout.String(), "1 functions searched: 0 SAME, 1 still open") {
		t.Errorf("exit %d: %s%s", c, stdout.String(), stderr.String())
	}
	if c := run(append(args[:len(args)-1:len(args)-1], "out2", "--hold", "0x401020"), &stdout, &stderr, copyStub{}); c != 3 {
		t.Errorf("a hold that is no range: exit %d, want 3", c)
	}
}

// A project's list, named from another folder, has its sources in the project's folder.
func TestSearchReadsAListsSourcesFromItsProject(t *testing.T) {
	args := searchFixture(t)
	for from, to := range map[string]string{"f.toml": "proj/.reddington/functions.toml", "src": "proj/src"} {
		if err := os.MkdirAll(filepath.Dir(to), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(from, to); err != nil {
			t.Fatal(err)
		}
	}
	args[slices.Index(args, "f.toml")] = "proj/.reddington/functions.toml"
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, copyStub{}); c != 0 || !strings.Contains(stdout.String(), "2 functions searched: 1 SAME, 1 still open") {
		t.Errorf("exit %d: %s%s", c, stdout.String(), stderr.String())
	}
}

// headerStub is a compiler that needs the project's header in its working directory, as the real one does for an include.
type headerStub struct{ copyStub }

func (s headerStub) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	if _, err := os.Stat(filepath.Join("include", "k.h")); err != nil {
		return []byte("candidate.cpp(3) : fatal error C1083: cannot open include file: 'k.h'\n"), errors.New("exit status 2")
	}
	return s.copyStub.Run(ctx, name, args)
}

// headerFixture is searchFixture with a draft whose parameter has a type that only a header names. The type stands
// between a star and a name, so the source alone does not say that it is one.
func headerFixture(t *testing.T) []string {
	t.Helper()
	args := searchFixture(t)
	files := map[string]string{
		"include/k.h": "class Port;\n",
		"src/c_00401010.cpp": "// 0x00401010 OPEN flags=/O2 size=4\n// OPEN: byte 1 differs.\n#include \"k.h\"\n" +
			"struct S1 { int unk0; int unk4; int f8; };\n\nint fn_00401010(S1 *a, Port *port)\n{\n    return a->f8;\n}\n",
	}
	for name, text := range files {
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return args
}

func TestSearchReadsASourceThatUsesTheProjectsHeaders(t *testing.T) {
	args := headerFixture(t)
	var stdout, stderr bytes.Buffer
	if c := run(append(args, "--include-dir", "include"), &stdout, &stderr, headerStub{}); c != 0 {
		t.Fatalf("exit %d: %s%s", c, stdout.String(), stderr.String())
	}
	if want := "c_00401010 0x00401010 4 SAME"; !strings.Contains(stdout.String(), want) {
		t.Errorf("no %q in\n%s", want, stdout.String())
	}
	got, err := os.ReadFile("out/accepted/c_00401010.cpp")
	if err != nil || !strings.Contains(string(got), "Port *port") || !strings.Contains(string(got), "#include \"k.h\"") {
		t.Errorf("accepted source (%v):\n%s", err, got)
	}
	if _, err := os.Stat("out/work"); err == nil {
		t.Error("the scratch folder was left behind")
	}
}

func TestSearchWithoutTheHeadersDoesNotReadTheirTypes(t *testing.T) {
	args := headerFixture(t)
	var stdout, stderr bytes.Buffer
	run(args, &stdout, &stderr, headerStub{})
	if !strings.Contains(stdout.String(), "c_00401010 0x00401010 4 REFUSED source not understood") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
}

// A search that keeps the meaning of a draft makes no change that could alter it, and still takes the junk out of the
// nearest spelling: "+ 0" is no change a programmer wrote.
func TestSearchThatKeepsTheMeaningTakesOutWhatItLeavesBehind(t *testing.T) {
	args := searchFixture(t)
	draft := "// 0x00401010 OPEN flags=/O2 size=4\n// OPEN: byte 1 differs.\nstruct S1 { int unk0; int unk4; int f8; };\n\n" +
		"int fn_00401010(S1 *a)\n{\n    return a->f8 + 0;\n}\n"
	if err := os.WriteFile("src/c_00401010.cpp", []byte(draft), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if c := run(append(args, "--keep-meaning"), &stdout, &stderr, copyStub{}); c != 0 {
		t.Fatalf("exit %d: %s%s", c, stdout.String(), stderr.String())
	}
	got, err := os.ReadFile("out/accepted/c_00401010.cpp")
	if err != nil || strings.Contains(string(got), "+ 0") || !strings.Contains(string(got), "a->f8;") {
		t.Errorf("accepted source (%v):\n%s\nstdout:\n%s", err, got, stdout.String())
	}
}

// aloneStub takes spellings together but not the one that the gate compiles at the end.
type aloneStub struct{ copyStub }

func (s aloneStub) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	if strings.HasSuffix(args[len(args)-1], "candidate.cpp") {
		return []byte("Compiler Version 12\n\ncandidate.cpp(3) : error C2733: second C linkage\n"), errors.New("exit status 2")
	}
	return s.copyStub.Run(ctx, name, args)
}

func TestASourceThatDoesNotCompileAloneDoesNotEndTheSearch(t *testing.T) {
	args := searchFixture(t)
	var stdout, stderr bytes.Buffer
	run(args, &stdout, &stderr, aloneStub{})
	if !strings.Contains(stdout.String(), "compiles only among others: candidate.cpp(3) : error C2733") || strings.Contains(stderr.String(), "ERROR") {
		t.Errorf("stdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}
}
