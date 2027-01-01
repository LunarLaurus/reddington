package x86gate

import (
	"bytes"
	"context"
	"os"
	"reddington/internal/adapters/x86/x86fixture"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/csrc"
)

// tieStub is a compiler that settles a tie by what stands before the function: alone it takes the value through another
// register, below stdlib.h it takes it directly. Together with others the first spelling of a batch is alone.
type tieStub struct{ copyStub }

func (s tieStub) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	if out, done := x86fixture.Preprocess("", name, args); done {
		return out, nil
	}
	path := args[len(args)-1]
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.HasSuffix(path, "candidate.cpp") && !bytes.Contains(src, []byte("#include <stdlib.h>")) {
		if err := os.WriteFile(path, bytes.ReplaceAll(src, []byte("return a->f8;"), []byte("return v1;")), 0o600); err != nil {
			return nil, err
		}
	}
	return s.copyStub.Run(ctx, name, args)
}

func TestASourceIsTriedBelowItsHeaders(t *testing.T) {
	args := append(searchFixture(t), "--compiler", "msvc-5.0-sp3")
	if err := os.MkdirAll("cc/BIN", 0o750); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"CL.EXE", "c1.dll", "c1xx.dll", "c2.exe", "mspdb50.dll"} {
		if err := os.WriteFile("cc/BIN/"+f, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var stdout, stderr bytes.Buffer
	if c := run(args, &stdout, &stderr, tieStub{}); c != 0 {
		t.Fatalf("exit %d: %s", c, stderr.String())
	}
	got, err := os.ReadFile("out/accepted/c_00401010.cpp")
	if err != nil || !strings.HasPrefix(string(got), "// 0x00401010 MATCH flags=/O2 size=4\n#include <stdio.h>\n#include <stdlib.h>\n") {
		t.Errorf("accepted (%v):\n%s\n%s", err, got, stdout.String())
	}
}

func TestHeadersAreAddedOnce(t *testing.T) {
	text := "#include <string.h>\nint f(void);\n"
	if got := below([]string{"stdio.h", "string.h"}, text); got != "#include <stdio.h>\n"+text {
		t.Errorf("%q", got)
	}
	if got := below(nil, text); got != text {
		t.Errorf("%q", got)
	}
}

func TestOnlyAFullMatchIsEqual(t *testing.T) {
	for _, c := range []struct {
		v    gate.Verdict
		want bool
	}{{gate.Verdict{}, false}, {gate.Verdict{Same: true}, true}, {gate.Verdict{Same: true, Masked: 4}, false}, {gate.Verdict{Moved: true}, true}} {
		if equal(c.v) != c.want {
			t.Errorf("%+v", c.v)
		}
	}
}

func TestProbesDifferOnlyInWhatStandsInFront(t *testing.T) {
	got := probes("int f(void);\n", 3)
	if len(got) != 3 || got[0] != "int f(void);\n" || got[2] != "extern int probe0;\nextern int probe1;\nint f(void);\n" {
		t.Errorf("%q", got)
	}
}

func TestAFunctionIsSearchedUnderTheSwitchesItComesNearestWith(t *testing.T) {
	f, err := csrc.Parse("int fn_00401000(int a)\n{\n    return a;\n}\n")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		usual, other float64
		want         string
	}{{20, 3, "/O1"}, {20, 18.5, "/O2"}, {3, 2, "/O2"}, {0.5, 0, "/O2"}, {-1, 7, "/O1"}, {4, -1, "/O2"}} {
		got, err := nearestSet([]string{"/O2", "/O1"}, []*csrc.File{f}, func(set, _ string) (float64, bool, error) {
			d := c.usual
			if set == "/O1" {
				d = c.other
			}
			return d, d >= 0, nil
		})
		if err != nil || got != c.want {
			t.Errorf("%v: %s (%v)", c, got, err)
		}
	}
}
