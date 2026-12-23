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
