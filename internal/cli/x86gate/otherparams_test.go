package x86gate

import (
	"testing"

	"reddington/internal/csrc"
)

func TestASpellingWithAnotherParameterTypeIsTold(t *testing.T) {
	parse := func(s string) *csrc.File {
		f, err := csrc.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return f
	}
	drafts := []*csrc.File{parse("int fn_00401000(int a, int b) { return a + b; }")}
	if otherParams(drafts, "int fn_00401000(int x, int y) { return y; }", nil) {
		t.Error("other names are not other types")
	}
	if !otherParams(drafts, "int fn_00401000(int a, char b) { return a; }", nil) {
		t.Error("a char where the draft has an int went untold")
	}
}
