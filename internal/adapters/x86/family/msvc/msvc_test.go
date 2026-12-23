package msvc

import "testing"

func TestSwitchAllowList(t *testing.T) {
	for _, s := range []string{"/O2", "/Gy", "-O2", "/GR-"} {
		if err := (Family{}).CheckSwitches([]string{s}); err != nil {
			t.Errorf("%s refused for coff: %v", s, err)
		}
	}
	for _, s := range []string{"/Fo:x", "/Fe", "/I.", "/D", "/FI", "@r", "/link", "/Tc", "/Zi"} {
		if err := (Family{}).CheckSwitches([]string{s}); err == nil {
			t.Errorf("%q accepted for coff", s)
		}
	}
}
