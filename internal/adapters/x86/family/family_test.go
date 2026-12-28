package family

import "testing"

func TestAddressFromName(t *testing.T) {
	cases := map[string]struct {
		addr uint32
		ok   bool
	}{
		"@fn_0043f799$qv":         {0x43f799, true},
		"_g_00494af4":             {0x494af4, true},
		"@S@fn_00433706$qv":       {0x433706, true},
		"@S@_g_00494af4":          {0x494af4, true}, // an underscore after a decoration character is the compiler's prefix
		"_fn_0043f799":            {0x43f799, true},
		"fn_0043F799":             {0x43f799, true},
		"xfn_0043f799":            {0, false}, // joined to a letter on the left: not a standalone name
		"x__fn_0043f799":          {0, false}, // joined to a longer identifier by underscores
		"big_g_00494af4":          {0, false},
		"@fn_0043f799$g_00000001": {0, false}, // two different addresses
		"fn_0043f79":              {0, false},
		"fn_0043f7999":            {0, false},
		"fn_":                     {0, false},
		"":                        {0, false},
	}
	for name, want := range cases {
		addr, ok := AddressFromName(name)
		if addr != want.addr || ok != want.ok {
			t.Errorf("%q: got %#x, %v; want %#x, %v", name, addr, ok, want.addr, want.ok)
		}
	}
}

func TestAMemberNameResolvesToItsOwnAddressNotItsScopes(t *testing.T) {
	a, ok := AddressFromName("?fn_00401000@fn_00402000@@QAEXXZ")
	if !ok || a != 0x00401000 {
		t.Fatalf("got %#x %v", a, ok)
	}
}

func TestMemberRuleLeavesOtherSpellingsToTheGeneralRule(t *testing.T) {
	cases := map[string]struct {
		addr uint32
		ok   bool
	}{
		"?g_00401000@Class@@2HA":          {0x401000, true}, // a static data member
		"?fn_0040100@fn_00402000@@QAEXXZ": {0, false},       // seven digits do not make an address
		"@fn_00401000$qv":                 {0x401000, true}, // Borland, no leading question mark
		"@S@fn_00433706$qv":               {0x433706, true}, // Borland member
		"@fn_00401000@fn_00402000$qv":     {0, false},       // Borland name with two addresses stays refused
		"?fn_00401000@@YAXXZ":             {0x401000, true}, // plain function, handled by the general rule too
	}
	for name, want := range cases {
		addr, ok := AddressFromName(name)
		if addr != want.addr || ok != want.ok {
			t.Errorf("%q: got %#x, %v; want %#x, %v", name, addr, ok, want.addr, want.ok)
		}
	}
}

func TestAnAddressInTheSignatureStillMakesAMemberNameAmbiguous(t *testing.T) {
	if _, ok := AddressFromName("?fn_00401000@fn_00402000@@QAEXPAUfn_00403000@@@Z"); ok {
		t.Fatal("a name with another address among its parameters resolved")
	}
}
