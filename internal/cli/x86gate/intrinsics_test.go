package x86gate

import (
	"testing"

	"reddington/internal/adapters/x86/lift"
)

func TestTheStringFunctionsAskForIntrinsics(t *testing.T) {
	str := []string{"#include <string.h>\nint f(void);\n"}
	for _, c := range []struct{ flags, compiler, want string }{
		{"/G3 /Os /Oe", "msc-6.0-386", "/G3 /Os /Oe /Oi"},
		{"/G3 /Ox", "msc-6.0-386", "/G3 /Ox"},
		{"-3 -ps", "borland-4.02", "-3 -ps"},
	} {
		if got := withIntrinsics(c.flags, lift.DialectFor(c.compiler), str); got != c.want {
			t.Errorf("%s %s: %q", c.compiler, c.flags, got)
		}
	}
	if got := withIntrinsics("/G3", lift.DialectFor("msc-6.0-386"), []string{"int f(void);\n"}); got != "/G3" {
		t.Errorf("no string function: %q", got)
	}
}
