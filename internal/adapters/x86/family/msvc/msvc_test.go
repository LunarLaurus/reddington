package msvc

import "testing"

func TestSwitchAllowList(t *testing.T) {
	for _, s := range []string{"/O2", "/Gy", "-O2", "/GR-", "/Oa", "/Ow", "/Ow-", "/Zp1"} {
		if err := (Family{}).CheckSwitches([]string{s}); err != nil {
			t.Errorf("%s refused for coff: %v", s, err)
		}
	}
	for _, s := range []string{"/Fo:x", "/Fe", "/I.", "/D", "/FI", "@r", "/link", "/Tc", "/Zi", "/Oafile", "/O"} {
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

// Microsoft decorates a constructor, a destructor and the operators new and delete as ??0, ??1, ??2 and ??3 followed by the
// class name, so a class named after an address spells that address there as it does after a single ?.
func TestASpecialMemberOfAClassNamedAfterAnAddressSpellsIt(t *testing.T) {
	cases := map[string]struct {
		addr uint32
		ok   bool
	}{
		"??0fn_00444f55@@QAE@XZ":             {0x444f55, true},
		"??1fn_00444f55@@QAE@XZ":             {0x444f55, true},
		"??2fn_005272b5@@SAPAXI@Z":           {0x5272b5, true},
		"??3fn_005272b5@@SAXPAX@Z":           {0x5272b5, true},
		"??_Gfn_00444f55@@UAEPAXI@Z":         {0x444f55, true},
		"?fn_00444f55@@YAXXZ":                {0x444f55, true},
		"??0xfn_00444f55@@QAE@XZ":            {0, false}, // the token continues a longer word
		"??0fn_00444f55@@QAE@@fn_00000001@Z": {0, false}, // two different addresses
		"??2@YAPAXI@Z":                       {0, false},
	}
	for name, want := range cases {
		addr, ok := Family{}.AddressFromName(name)
		if ok != want.ok || addr != want.addr {
			t.Errorf("%s: got 0x%08x, %v; want 0x%08x, %v", name, addr, ok, want.addr, want.ok)
		}
	}
}

// An Anachron-R build finds BIN and INCLUDE through TOOLSET. Without it the program cannot open its own passes.
func TestARecompiledBuildIsToldWhereItsToolsetIs(t *testing.T) {
	if got := (Family{}).RecompiledEnv("/vc6"); len(got) != 1 || got[0] != "TOOLSET=/vc6" {
		t.Errorf("RecompiledEnv = %q, want TOOLSET=/vc6", got)
	}
}
