package family

import "testing"

func TestTheProgramVariableIsTheProfileNameInUpperCase(t *testing.T) {
	for id, want := range map[string]string{
		"msc-7.0":       "REDDINGTON_COMPILER_MSC_7_0",
		"borland":       "REDDINGTON_COMPILER_BORLAND",
		"msvc-6.0-8168": "REDDINGTON_COMPILER_MSVC_6_0_8168",
	} {
		if got := ProgramEnv(id); got != want {
			t.Errorf("ProgramEnv(%q) = %q, want %q", id, got, want)
		}
	}
}

func TestARecompiledProgramIsKnownByAnachronRsMarkers(t *testing.T) {
	if LooksRecompiled([]byte("MZ... Borland C++ 4.5 ...")) {
		t.Error("an original compiler was taken as recompiled")
	}
	for _, m := range []string{"uc_open", "MSC7_PROFILE", "MSC7_TRACE"} {
		if !LooksRecompiled([]byte("MZ..." + m + "...")) {
			t.Errorf("a program carrying %s was not taken as recompiled", m)
		}
	}
}

func TestEveryMeasuredProgramNamesARealFamilyAndProfile(t *testing.T) {
	seen := map[string]bool{}
	for _, k := range Known {
		if len(k.SHA256) != 64 || seen[k.SHA256] {
			t.Errorf("%s: not a lone SHA-256", k.SHA256)
		}
		seen[k.SHA256] = true
		if k.Profile == "" {
			continue
		}
		p, ok := Lookup(k.Profile)
		if !ok || p.Family != k.Family {
			t.Errorf("%s names profile %q of family %s, which does not exist", k.SHA256, k.Profile, k.Family)
		}
	}
}
