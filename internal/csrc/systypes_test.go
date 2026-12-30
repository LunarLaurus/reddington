package csrc

import "testing"

func TestParseTakesAPointerToASystemStructure(t *testing.T) {
	if _, err := Parse("void f(RECT *);\nint g(MSG *m, BITMAPINFO *b)\n{\n    return 0;\n}\n"); err != nil {
		t.Error(err)
	}
}
