package typeinfo

import (
	"strings"
	"testing"
)

// A class record's name is the program's bytes, and the declarations are compiled. A base or a member whose name is not an
// identifier is left out of them, and said.
func TestDeclarationsNameNoBaseOrMemberThatIsNotAnIdentifier(t *testing.T) {
	const hostile = "A{}; class B"
	m := hierarchy()
	m.record(0x1a00, 0x0c, hostile, 0xffffffff, 0, nil, nil)
	m.record(0x1b00, 0x20, "Holder", 0xffffffff, 0x1090, [][2]uint32{{0x1a00, 0}}, [][2]uint32{{0x1a00, 0x10}})
	header, _ := Declarations(m.read, []uint32{0x1b00}, nil, func(uint32) bool { return false })
	if !strings.Contains(header, "class Holder {") || !strings.Contains(header, "of a base or member of Holder is not written") {
		t.Errorf("header:\n%s", header)
	}
	for _, line := range strings.Split(header, "\n") {
		if strings.HasPrefix(line, "#include") || strings.HasPrefix(line, "class B") {
			t.Errorf("the name reached the declarations: %q", line)
		}
	}
}
