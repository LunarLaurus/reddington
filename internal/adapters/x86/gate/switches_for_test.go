package gate

import "testing"

// CheckSwitchesFor decides as the gate does: a runnable profile named by --compiler wins, else the object format's default.
func TestCheckSwitchesForFollowsTheGatesChoiceOfCompiler(t *testing.T) {
	cases := []struct {
		compiler, format string
		switches         []string
		ok               bool
	}{
		{"", "omf", []string{"-3", "-O1"}, true},
		{"", "", []string{"-3"}, true},
		{"", "omf", []string{"/O2"}, false},
		{"", "coff", []string{"/O2", "/Oy-", "/Gy"}, true},
		{"", "coff", []string{"-3"}, false},
		{"msvc-7.1", "", []string{"/O1"}, true},
		{"msvc-7.1", "omf", []string{"/O1"}, false}, // the profile writes coff
		{"borland-4.52", "", []string{"/O1"}, false},
		{"msvc-6.0", "", []string{"/O1"}, false}, // a frame the gate cannot run
		{"", "elf", []string{"-3"}, false},
	}
	for _, c := range cases {
		err := CheckSwitchesFor(c.compiler, c.format, c.switches)
		if (err == nil) != c.ok {
			t.Errorf("CheckSwitchesFor(%q, %q, %v) = %v, want ok=%v", c.compiler, c.format, c.switches, err, c.ok)
		}
	}
}

func TestHasFamilyNamesTheFamiliesTheGateCanCheck(t *testing.T) {
	for name, want := range map[string]bool{"borland": true, "msvc": true, "msc16": true, "msc386": true, "watcom": false, "": false} {
		if HasFamily(name) != want {
			t.Errorf("HasFamily(%q) = %v, want %v", name, !want, want)
		}
	}
}
