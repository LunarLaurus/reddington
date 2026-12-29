package permute

import (
	"strings"
	"testing"

	"reddington/internal/csrc"
)

func TestAGotoBehindTheSwitchIsABreak(t *testing.T) {
	source := "int f(int a)\n{\n    switch (a) {\n    default:\n        goto L1;\n    case 7:\n        return g();\n    }\nL1:\n    return 1;\n}\n"
	f, err := csrc.Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	if got := Structure(f).String(); strings.Contains(got, "goto") || !strings.Contains(got, "break;") {
		t.Errorf("%s", got)
	}
}
