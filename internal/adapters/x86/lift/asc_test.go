package lift

import "testing"

// C takes "..." only after a named parameter.
func TestAsCWritesAnAnyFunctionWithoutDots(t *testing.T) {
	got, ok := AsC("typedef int(__cdecl *p)(...);\nint f(const char *, ...);\n")
	if !ok || got != "typedef int(__cdecl *p)();\nint f(const char *, ...);\n" {
		t.Errorf("%v %q", ok, got)
	}
}
