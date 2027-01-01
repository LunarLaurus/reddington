package x86gate

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/x86fixture"
)

// flagStub compiles any source to the getter's right bytes when its header names the switch set right, and to wrong
// bytes otherwise, so a round under the wrong set is DIFFERENT and the next one is SAME.
type flagStub struct{ right string }

func (s flagStub) Run(_ context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	src, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		return nil, err
	}
	code := []byte{0x8b, 0x41, 0x10, 0xc3} // wrong
	if strings.Contains(string(src), "flags="+s.right+" ") {
		code = []byte{0x8b, 0x41, 0x0c, 0xc3} // the getter at 0x401010
	}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			return nil, os.WriteFile(p, x86fixture.OMF([]x86fixture.Func{{Name: "@fn$qv", Code: code}}), 0o600)
		}
	}
	return nil, errors.New("no -o argument")
}

var _ gate.Runner = flagStub{}

func TestRoundsGateEachRoundAndKeepWhatIsSame(t *testing.T) {
	dir, seedArgs := seedsFixture(t)
	t.Chdir(dir)
	args := append([]string{"rounds"}, seedArgs[1:]...)
	args = append(args, "--compiler-dir", "cc", "--flags", "-O1", "--flags", "-O2")
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, flagStub{right: "-O2"}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	out := stdout.String()
	if lines, err := os.ReadFile(filepath.Join(dir, "out", "round1", "gate.txt")); err != nil ||
		!strings.Contains(string(lines), "tl_00401010 0x00401010 4 SAME") {
		t.Errorf("round1/gate.txt (%v):\n%s", err, lines)
	}
	for _, want := range []string{
		"round 0: 3 candidates: 3 functions: 0 SAME, 3 DIFFERENT",
		"round 1: 3 candidates: 3 functions: 1 SAME, 2 DIFFERENT", "masked; kept 1\n",
		"accepted: 1 of 3 seed functions\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("output lacks %q:\n%s", want, out)
		}
	}
	got, err := os.ReadFile(filepath.Join(dir, "out", "accepted", "tl_00401010.cpp"))
	if err != nil || !strings.HasPrefix(string(got), "// 0x00401010 MATCH flags=-O2 size=4\n") {
		t.Errorf("accepted source (%v):\n%s", err, got)
	}
	report, _ := os.ReadFile(filepath.Join(dir, "out", "accepted.csv"))
	if want := "address,size,kind,form,flags,file\n0x00401010,4,get,member int,-O2,tl_00401010.cpp\n"; string(report) != want {
		t.Errorf("accepted.csv =\n%s\nwant\n%s", report, want)
	}
	if wd, _ := os.Getwd(); wd != dir {
		if a, _ := filepath.EvalSymlinks(wd); a != dir {
			t.Errorf("rounds left the working directory at %s", wd)
		}
	}
}

// Twins copy matched sources, which may include the project's headers, so those runs take --include-dir.
func TestRoundsWithTwinsCopyTheProjectsHeaders(t *testing.T) {
	dir, seedArgs := seedsFixture(t)
	t.Chdir(dir)
	if err := os.MkdirAll("include", 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("include/types.h", []byte("struct T { int a; };\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"rounds"}, seedArgs[1:]...)
	args = append(args, "--compiler-dir", "cc", "--flags", "-O2", "--twins", "--include-dir", "include")
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, flagStub{right: "-O2"}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	if _, err := os.Stat(filepath.Join(dir, "out", "include", "types.h")); err != nil {
		t.Error(err)
	}
}

func TestRoundsRefusesAnIncludeDirAndAnExistingOut(t *testing.T) {
	dir, seedArgs := seedsFixture(t)
	t.Chdir(dir)
	base := append([]string{"rounds"}, seedArgs[1:]...)
	base = append(base, "--compiler-dir", "cc")
	var stdout, stderr bytes.Buffer
	if c := run(append(base, "--include-dir", "include"), &stdout, &stderr, flagStub{}); c == 0 {
		t.Error("an --include-dir was taken")
	}
	if err := os.MkdirAll(filepath.Join(dir, "out"), 0o750); err != nil {
		t.Fatal(err)
	}
	if c := run(base, &stdout, &stderr, flagStub{}); c == 0 {
		t.Error("an existing --out was taken")
	}
}
