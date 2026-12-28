package gate

import "testing"

func TestWrapGlobals(t *testing.T) {
	body := "extern \"C\" __declspec(dllimport) void* __stdcall Make(const void*);\nvoid f() { ::Make(0); ::Other(); C::Make(1); }\n"
	want := "extern \"C\" __declspec(dllimport) void* __stdcall Make(const void*);\nvoid f() { v3::Make(0); ::Other(); C::Make(1); }\n"
	if got := wrapGlobals(body, 3); got != want {
		t.Fatalf("got %q", got)
	}
}

func TestWrapGlobalsLeavesWhatItDoesNotDeclare(t *testing.T) {
	cases := map[string]string{
		"no extern declaration":       "void f() { ::Make(0); }\n",
		"a member scope, not global":  "extern \"C\" void Make(int);\nvoid f() { p->::Make(0); a::Make(0); a.b::Make(0); }\n",
		"an extern in a comment line": "// extern \"C\" void Make(int);\nvoid f() { ::Make(0); }\n",
	}
	for name, body := range cases {
		if got := wrapGlobals(body, 5); got != body {
			t.Errorf("%s: changed to %q", name, got)
		}
	}
}

func TestWrapGlobalsHandlesTheStartOfTheBodyAndSeveralCalls(t *testing.T) {
	body := "extern \"C\" int Make(int);\nextern \"C\" int Free(int);\n::Make(::Free(1));\n"
	want := "extern \"C\" int Make(int);\nextern \"C\" int Free(int);\nv2::Make(v2::Free(1));\n"
	if got := wrapGlobals(body, 2); got != want {
		t.Fatalf("got %q", got)
	}
}
