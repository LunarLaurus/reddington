package family

import "testing"

// A compiler id is a profile id, or a name that begins with a family's own; the second finds the family's default profile.
func TestForCompilerIDFindsAProfileOrTheFamilyDefault(t *testing.T) {
	cases := map[string]struct {
		id, family string
		exact      bool
	}{
		"borland-4.52":    {"borland-4.52", "borland", true},
		"msvc-6.0":        {"msvc-6.0", "msvc", true},
		"msvc-6.0-8966":   {"msvc-6.0-8966", "msvc", true},
		"borland-cpp-4.5": {"borland", "borland", false},
		"msvc":            {"msvc", "msvc", true},
		"msvc-9.9":        {"msvc", "msvc", false},
		"msc-7.0":         {"msc-7.0", "msc16", true},
	}
	for id, want := range cases {
		p, exact, ok := ForCompilerID(id)
		if !ok || p.ID != want.id || p.Family != want.family || exact != want.exact {
			t.Errorf("ForCompilerID(%q) = %s %s exact=%v ok=%v, want %+v", id, p.ID, p.Family, exact, ok, want)
		}
	}
	for _, id := range []string{"", "borlandx", "ido5.3-recomp", "watcom-11"} {
		if _, _, ok := ForCompilerID(id); ok {
			t.Errorf("ForCompilerID(%q) found a profile", id)
		}
	}
}
