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

// The thread information block's exception list is reached through fs:[__except_list]; the run-time library defines that
// symbol as the absolute value 0, so it is the same in every program and needs no symbol map.
func TestTheExceptionListIsTheAbsoluteSymbolZero(t *testing.T) {
	if a, ok := (Family{}).AbsoluteSymbol("__except_list"); !ok || a != 0 {
		t.Errorf("__except_list = %#x, %v; want 0, true", a, ok)
	}
	for _, name := range []string{"_except_list", "__except_list2", "_printf", ""} {
		if _, ok := (Family{}).AbsoluteSymbol(name); ok {
			t.Errorf("%q is taken for an absolute symbol", name)
		}
	}
}
