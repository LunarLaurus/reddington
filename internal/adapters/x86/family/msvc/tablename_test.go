package msvc

import "testing"

func TestAVirtualTableNameResolvesByTheClassNamedAfterIt(t *testing.T) {
	a, ok := Family{}.AddressFromName("??_7vt_00403000@@6B@")
	if !ok || a != 0x00403000 {
		t.Fatalf("got %#x %v", a, ok)
	}
	if _, ok := (Family{}).AddressFromName("??_7vt_00403000@@6BBase@@@"); ok {
		t.Fatal("a table of one of several bases resolved to the class's address")
	}
	for _, name := range []string{"??_7vt_0040300@@6B@", "??_7Widget@@6B@", "??_7vt_00403000@@6B@x", "?vt_00403000@@6B@"} {
		if a, ok := (Family{}).AddressFromName(name); ok {
			t.Errorf("%q resolved to %#x", name, a)
		}
	}
}
