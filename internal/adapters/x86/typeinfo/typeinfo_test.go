package typeinfo

import (
	"errors"
	"strings"
	"testing"
)

// memory is a reader over a few bytes placed at base.
type memory struct {
	base uint32
	data []byte
}

func (m memory) read(va uint32, n int) ([]byte, error) {
	if va < m.base || int(va-m.base)+n > len(m.data) {
		return nil, errors.New("outside")
	}
	return m.data[va-m.base : int(va-m.base)+n], nil
}

// image holds, at 0x1000, a pointer descriptor for "Thing *" whose pointee is the class descriptor at 0x1020 for "Thing".
func image() memory {
	d := make([]byte, 0x60)
	copy(d[0x00:], []byte{4, 0, 0, 0, 0x90, 0, 0x0c, 0, 0x20, 0x10, 0, 0})
	copy(d[0x0c:], "Thing *\x00")
	copy(d[0x20:], []byte{0x18, 0, 0, 0, 0x03, 0, 0x14, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3, 0, 0, 0})
	copy(d[0x34:], "Thing\x00")
	return memory{base: 0x1000, data: d}
}

func TestAPointerDescriptorIsDecodedAndItsPointeeFollowed(t *testing.T) {
	d, err := Decode(image().read, 0x1000)
	if err != nil {
		t.Fatal(err)
	}
	if d.Size != 4 || d.Mask != 0x90 || d.Name != "Thing *" || len(d.Fields) != 1 || d.Fields[0] != 0x1020 {
		t.Fatalf("descriptor = %+v", d)
	}
	p, err := Decode(image().read, d.Fields[0])
	if err != nil || p.Name != "Thing" || p.Size != 0x18 || p.Mask != 3 || len(p.Fields) != 3 {
		t.Fatalf("pointee = %+v, %v", p, err)
	}
}

func TestSomethingThatIsNotADescriptorIsRefused(t *testing.T) {
	m := image()
	if _, err := Decode(m.read, 0x1004); err == nil {
		t.Error("a descriptor decoded from the middle of one")
	}
	bad := memory{base: 0x1000, data: append([]byte{4, 0, 0, 0, 0, 0, 0x0c, 0, 0, 0, 0, 0}, []byte("Th\x01ng\x00")...)}
	if _, err := Decode(bad.read, 0x1000); err == nil {
		t.Error("a name with a control character was accepted")
	}
	if _, err := Decode(m.read, 0x2000); err == nil {
		t.Error("an address outside the image was accepted")
	}
}

func TestTheLineSaysWhatEachFieldIs(t *testing.T) {
	d, _ := Decode(image().read, 0x1000)
	line := d.String()
	for _, want := range []string{"0x00001000", "size 4", "mask 0x0090", `name "Thing *"`, "fields 0x00001020"} {
		if !strings.Contains(line, want) {
			t.Errorf("line %q lacks %q", line, want)
		}
	}
}
