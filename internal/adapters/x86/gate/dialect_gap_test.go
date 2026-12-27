package gate

import (
	"testing"

	"reddington/internal/adapters/x86/lift"
)

// KNOWN GAP, pinned as it is today and not as it should be: draft, adopt and search resolve the dialect from the
// --compiler string as given, which is empty on a default run, while the gate resolves the profile that the empty name
// defaults to. A default run is therefore spelled for as generic C and compiled as the default profile. When a later
// change resolves the profile first and passes its id on, this test fails, which is the visible change;
// docs/X86-GATE.md names the gap.
func TestADefaultRunIsSpelledAsGenericAndCompiledAsItsDefaultProfile(t *testing.T) {
	for _, tc := range []struct {
		objFormat string
		profile   string
		compiled  string
	}{
		{"coff", "msvc", "msvc"},
		{"omf", "borland", "borland"},
	} {
		prof, _, err := profileFor("", tc.objFormat)
		if err != nil {
			t.Fatal(err)
		}
		if prof.ID != tc.profile {
			t.Fatalf("%s: the default profile is %q, want %q", tc.objFormat, prof.ID, tc.profile)
		}
		if got := lift.DialectFor(prof.ID).Name; got != tc.compiled {
			t.Errorf("%s: the gate's dialect is %q, want %q", tc.objFormat, got, tc.compiled)
		}
		if got := lift.DialectFor("").Name; got != "generic" {
			t.Errorf("%s: the dialect that draft, adopt and search resolve from no --compiler is %q, want generic",
				tc.objFormat, got)
		}
	}
}
