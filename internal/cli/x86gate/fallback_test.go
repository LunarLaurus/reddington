package x86gate

import (
	"strings"
	"testing"

	"reddington/internal/adapters/x86/gate"
	"reddington/internal/adapters/x86/lift"
	"reddington/internal/permute"
)

func TestSweepReachesAnotherSwitchSet(t *testing.T) {
	compile := func(fn gate.Function, texts []string) ([]permute.Compiled, error) {
		var out []permute.Compiled
		for i := range texts {
			equal := fn.Flags == "-b"
			out = append(out, permute.Compiled{Index: i, Equal: func() bool { return equal }})
		}
		return out, nil
	}
	text := "int f(int a, int b)\n{\n    return a + b;\n}\n"
	got, at, ok, err := sweep(lift.DialectFor("borland-4.02"), text, gate.Function{Flags: "-a"}, []string{"-a", "-b"}, 8, compile)
	if err != nil || !ok || at.Flags != "-b" || !strings.Contains(got, "int f") {
		t.Fatalf("got %q flags %q ok %v err %v", got, at.Flags, ok, err)
	}
}

func TestOtherSpellingsAddTheEndings(t *testing.T) {
	got := otherSpellings(lift.DialectFor("borland-4.02"), "int f(int a)\n{\n    return a;\n}\n")
	if len(got) == 0 || !strings.Contains(got[0], "goto dead0") {
		t.Fatalf("spellings: %q", got)
	}
}
