package gate

import (
	"strings"
	"testing"
)

func TestAFunctionNameCannotLeaveTheWorkingDirectory(t *testing.T) {
	entry := func(name string) []byte {
		return []byte("[[function]]\nname = \"" + name + "\"\nsource = \"src/a.cpp\"\naddress = \"0x00401000\"\nsize = 6\n")
	}
	for _, bad := range []string{"../../x", "..", ".hidden", "a/b", `a\\b`, "a b", "a:b"} {
		if _, err := ParseFunctions(entry(bad)); err == nil || !strings.Contains(err.Error(), "name") {
			t.Errorf("name %q: err = %v, want a refusal", bad, err)
		}
	}
	for _, good := range []string{"ww_1", "fn_00401000", "sw-1", "a.b", "7"} {
		if _, err := ParseFunctions(entry(good)); err != nil {
			t.Errorf("name %q refused: %v", good, err)
		}
	}
}
