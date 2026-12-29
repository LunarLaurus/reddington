package gate

import "testing"

// A STUB line is a function header like any other: the functions after it keep their place in the file.
func TestAStubHeaderCountsInTheOrderOfAFile(t *testing.T) {
	source := []byte("// 0x00401000 MATCH flags=/O2 size=8\n// 0x00401010 STUB\n// 0x00401020 OPEN flags=/O2 size=8\n")
	index, total, found := HeaderOrdinal(source, 0x00401020)
	if !found || index != 3 || total != 3 {
		t.Errorf("index %d total %d found %v", index, total, found)
	}
}
