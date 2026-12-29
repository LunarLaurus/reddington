package x86gate

import (
	"bytes"
	"strings"
	"testing"

	"reddington/internal/adapters/x86/x86fixture"
)

func TestSwitchesScoresEachSet(t *testing.T) {
	scratch(t, "// 0x00401000 MATCH size=10\nint f() { return 0; }\n")
	run1 := func(object []byte, sets ...string) (int, string) {
		args := append([]string{"switches", "--target", "WIDGET.EXE", "--compiler-dir", "cc", "--jobs", "1", "src/f.cpp"}, sets...)
		var out, errs bytes.Buffer
		return run(args, &out, &errs, &stub{object: object}), out.String() + errs.String()
	}
	same := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: code}})
	if got, text := run1(same, "-3 -r-", "-3"); got != 0 || !strings.HasPrefix(text, "OK switches \"-3 -r-\"") ||
		strings.Count(text, "1/1") != 2 {
		t.Errorf("%d %s", got, text)
	}
	other := append([]byte(nil), code...)
	other[1] = 0x8c
	differs := x86fixture.OMF([]x86fixture.Func{{Name: "@f$qv", Code: other}})
	if got, text := run1(differs, "-3"); got != 1 || !strings.HasPrefix(text, "FAIL") || !strings.Contains(text, "0/1") {
		t.Errorf("%d %s", got, text)
	}
}
