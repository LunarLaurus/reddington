package x86gate

import (
	"bytes"
	"context"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/foreign"
)

// putIn is put, after making the file's folder.
func putIn(t *testing.T, name, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		t.Fatal(err)
	}
	put(t, name, text)
}

func TestSweepAddsALearnedDeclarationOnlyWhenItsUsersStaySame(t *testing.T) {
	const header = "#ifndef LEARNED_H\n#define LEARNED_H\n#endif\n"
	source := matchHead + "#include \"learned.h\"\nint f() { return g_00401008; }\n"
	other := matchHead + "extern int g_00401008;\nextern int g_00402000;\n"
	for _, tc := range []struct {
		name   string
		object []byte
		added  bool
	}{
		{"same", objectOf(code), true},
		{"different", objectOf(farBytes), false},
	} {
		keepTree(t, map[string]string{})
		for name, text := range map[string]string{"src/f.cpp": source, "learnt/m.cpp": other, "include/learned.h": header} {
			putIn(t, name, text)
		}
		got, out, errText := sweepRun(t, &byText{other: tc.object}, "--learn", "learnt", "--learned-header", "include/learned.h")
		text := read(t, "include/learned.h")
		want := header
		if tc.added {
			want = "#ifndef LEARNED_H\n#define LEARNED_H\nextern int g_00401008;\n#endif\n"
		}
		// The name no matched function uses is never added.
		if got != 0 || text != want || !strings.Contains(out, "1 that no matched function uses") {
			t.Errorf("%s: exit %d, header %q, stdout %q, stderr %q", tc.name, got, text, out, errText)
		}
	}
}

func TestSweepRemovesAHeaderItMadeWhenTheGateRefuses(t *testing.T) {
	keepTree(t, map[string]string{})
	putIn(t, "src/f.cpp", matchHead+"#include \"learned.h\"\nint f() { return g_00401008; }\n")
	putIn(t, "learnt/m.cpp", matchHead+"extern int g_00401008;\n")
	got, out, errText := sweepRun(t, &byText{other: objectOf(farBytes)}, "--learn", "learnt", "--learned-header", "learned.h")
	if got != 0 || read(t, "learned.h") != "(absent)" || !strings.Contains(out, "is not SAME with it") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

// A user that does not include the header compiles the same with any entry, so nothing is written for it.
func TestSweepAddsNothingNoUserCompiles(t *testing.T) {
	const header = "// learned\n"
	keepTree(t, map[string]string{})
	putIn(t, "src/f.cpp", matchHead+"int f() { return g_00401008; }\n")
	putIn(t, "learnt/m.cpp", matchHead+"extern int g_00401008;\n")
	putIn(t, "learned.h", header)
	got, out, errText := sweepRun(t, &byText{other: objectOf(code)}, "--learn", "learnt", "--learned-header", "learned.h")
	if got != 0 || read(t, "learned.h") != header || !strings.Contains(out, "1 whose users do not include the header") {
		t.Fatalf("exit %d, stdout %q, stderr %q", got, out, errText)
	}
}

// A run stopped while an entry is being checked takes it out again.
func TestLearnIntoInterruptedLeavesTheHeader(t *testing.T) {
	const header = "// learned\n"
	keepTree(t, map[string]string{})
	putIn(t, "src/f.cpp", matchHead+"#include \"learned.h\"\nint f() { return g_00401008; }\n")
	putIn(t, "learnt/m.cpp", matchHead+"extern int g_00401008;\n")
	putIn(t, "learned.h", header)
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	common := addCommon(fs)
	if err := parse(fs, []string{"--target", "WIDGET.EXE", "--compiler-dir", "cc"}, common); err != nil {
		t.Fatal(err)
	}
	cfg, list, err := common.loadForSources(&bytes.Buffer{}, ".reddington/flags")
	if err != nil {
		t.Fatal(err)
	}
	s := &sweeper{in: keepInput{cfg: cfg, list: list, jobs: 1, runner: &byText{other: objectOf(code)}},
		stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.learnInto(ctx, "learned.h", []string{"learnt"}); err == nil || read(t, "learned.h") != header {
		t.Fatalf("%v, header %q", err, read(t, "learned.h"))
	}
}

func TestSweepRefusesALearnedHeaderItCannotWrite(t *testing.T) {
	for _, extra := range [][]string{
		{"--learned-header", "learned.h"},
		{"--learn", "src", "--learned-header", "../learned.h"},
		{"--learn", "src", "--learned-header", "src/f.cpp"},
	} {
		keepTree(t, map[string]string{})
		if got, _, errText := sweepRun(t, &byText{}, extra...); got != 3 {
			t.Errorf("%v: exit %d, stderr %q", extra, got, errText)
		}
	}
}

func TestDeclaresAStructureByItsDefinition(t *testing.T) {
	e := foreign.Entry{Name: "C", Aggregate: true}
	if declares([]byte("struct C;\nC *p;\n"), e) || !declares([]byte("class C {\n};\n"), e) {
		t.Error("a structure counts as declared by its definition alone")
	}
}
