package csrc

import (
	"strings"
	"testing"
)

// A class may define its member functions inside itself, with or without a `;` behind the body, and a member function
// may carry `const` between its parameters and its body.
func TestAMemberFunctionWithABodyIsKept(t *testing.T) {
	for name, src := range map[string]string{
		"constructor":   "struct R { long left; R(int l) { left = l; } int Get() const { return left; } };\nint f(R *p) { return p->Get(); }\n",
		"const only":    "struct R { long left; int Get() const { return left; } };\nint f(R *p) { return p->Get(); }\n",
		"no semicolon":  "class R { public: int Get() { return 1; } }\n;int f(R *p) { return p->Get(); }\n",
		"after a field": "struct R { int Get() const { return 1; } long left; };\nint f(R *p) { return p->left; }\n",
	} {
		f, err := Parse(src)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		out := f.String()
		if !strings.Contains(out, "Get()") {
			t.Errorf("%s: the member is missing from:\n%s", name, out)
		}
		if _, err := Parse(out); err != nil {
			t.Errorf("%s: the printed file does not read back: %v", name, err)
		}
	}
}

// T name(args) declares an object made by its constructor.
func TestADeclarationWithConstructorArgumentsIsKept(t *testing.T) {
	src := "struct R { R(int l); };\nint f(int a) { R r(a, (a + 1)); return a; }\n"
	f, err := Parse(src)
	if err != nil {
		t.Fatal(err)
	}
	if out := f.String(); !strings.Contains(out, "R r(a, (a + 1));") {
		t.Errorf("the declaration is missing from:\n%s", out)
	}
}
