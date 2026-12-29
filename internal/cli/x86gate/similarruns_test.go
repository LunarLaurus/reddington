package x86gate

import (
	"strings"
	"testing"
)

func TestADonorsSourceIsRenamedForTheTarget(t *testing.T) {
	donor := "// 0x00401000 MATCH flags=/O2 size=10\r\n// SYMBOL: ?fn_00401000@S@@QAEXXZ\r\n// A note about the donor.\r\nstruct S { void fn_00401000(); };\r\nvoid S::fn_00401000() {}\r\n"
	got, ok := graftSource(donor, 0x401000, 0x402000, "/O2 /GX", 24)
	want := "// 0x00402000 OPEN flags=/O2 /GX size=24\n// SYMBOL: ?fn_00402000@S@@QAEXXZ\n// OPEN: does not match yet.\n"
	if !ok || !strings.HasPrefix(got, want) || strings.Contains(got, "note about") || !strings.Contains(got, "void S::fn_00402000() {}") {
		t.Errorf("ok %v:\n%s", ok, got)
	}
	for name, bad := range map[string]string{
		"two functions": donor + "// 0x00401100 MATCH flags=/O2 size=3\n",
		"another name":  "// 0x00401000 MATCH flags=/O2 size=10\nint f() { return 0; }\n",
	} {
		if _, ok := graftSource(bad, 0x401000, 0x402000, "/O2", 3); ok {
			t.Errorf("%s was grafted", name)
		}
	}
	if got := mostShared(map[uint32]int{1: 5, 2: 9, 3: 5}, 2); len(got) != 2 || got[0] != 2 || got[1] != 1 {
		t.Errorf("most shared %v", got)
	}
}

func TestAWholeBodyIsOnlyGraftedBetweenFunctionsOfLikeSize(t *testing.T) {
	for _, c := range []struct {
		donor, target int
		want          bool
	}{{100, 100, true}, {100, 125, true}, {125, 100, true}, {100, 140, false}, {140, 100, false}, {46, 2315, false}} {
		if got := likeSize(c.donor, c.target); got != c.want {
			t.Errorf("likeSize(%d, %d) = %v", c.donor, c.target, got)
		}
	}
}
