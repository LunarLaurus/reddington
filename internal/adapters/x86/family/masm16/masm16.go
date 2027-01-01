// Package masm16 is Microsoft's macro assembler for 16-bit Windows programs, run as Anachron-R's native recompilations:
// MASM 5.10 (family Family) and ML 6.15 (family ML). It exists for the functions of a program that were written by hand in
// assembly, which no C compiler can be made to reproduce. A source states instructions only, by the rules of the 32-bit
// assembler's, and the gate takes it only for functions whose bytes in the program show hand-written code.
//
// The two assemblers are two families because their command lines differ. Each profile says which one it is; neither says
// which assembler a program was built with.
package masm16

import (
	"fmt"
	"slices"
	"strings"

	"reddington/internal/adapters/x86/family/masm386"
	"reddington/internal/adapters/x86/family/msc16"
)

// Family is MASM 5.10. Its objects, names and recompiled environment are those of the 16-bit C compiler. The zero value is
// ready to use.
type Family struct{ msc16.Family }

// Name returns "masm16".
func (Family) Name() string { return "masm16" }

// Assembles marks an assembler: it has no preprocessor, and CheckSource stands in for the check of preprocessed text.
func (Family) Assembles() {}

// AllowsBasedExterns reports false: a based extern is a C declaration.
func (Family) AllowsBasedExterns() bool { return false }

// CFamily returns the C family whose sources a program's tree holds beside its assembly sources. The scan of the tree reads
// those C sources by that family's rules, for a 16-bit program only.
func (Family) CFamily() msc16.Family { return msc16.Family{} }

// ShortNames reports true: MASM 5.10 is a DOS program and opens only 8.3 names.
func (Family) ShortNames() bool { return true }

// caseSwitch keeps the case of public and external names, which MASM 5.10 otherwise folds to capitals.
const caseSwitch = "/Mx"

// Args builds "/Mx source,object;". The assembler reads "/" as the start of a switch, so paths go with backslashes.
func (Family) Args(_, obj, src, _ string, _, _ []string) []string {
	back := func(p string) string { return strings.ReplaceAll(p, "/", `\`) }
	return []string{caseSwitch, back(src) + "," + back(obj) + ";"}
}

// CheckSwitches refuses every switch but /Mx, which Args passes in any case.
func (Family) CheckSwitches(flags []string) error { return only(flags, caseSwitch) }

// CheckSource refuses what the 32-bit assembler's sources may not hold.
func (Family) CheckSource(path string, src []byte) error {
	return masm386.Family{}.CheckSource(path, src)
}

// ML is ML 6.15, the last MASM that writes 16-bit OMF objects this package runs. The zero value is ready to use.
type ML struct{ Family }

// Name returns "ml16".
func (ML) Name() string { return "ml16" }

// ShortNames reports false: ML 6.15 is a Win32 program.
func (ML) ShortNames() bool { return false }

// mlCaseSwitch is ML's form of /Mx: it keeps the case of public and external names.
const mlCaseSwitch = "/Cx"

// Args builds "/nologo /c /Cx /Foobject source". ML reads "/" as the start of a switch, so paths go with backslashes.
func (ML) Args(_, obj, src, _ string, _, _ []string) []string {
	back := func(p string) string { return strings.ReplaceAll(p, "/", `\`) }
	return []string{"/nologo", "/c", mlCaseSwitch, "/Fo" + back(obj), back(src)}
}

// CheckSwitches refuses every switch but /Cx and MASM's name for it, /Mx, so that a source header can move between the two
// assemblers unchanged. Args passes /Cx in any case.
func (ML) CheckSwitches(flags []string) error { return only(flags, mlCaseSwitch, caseSwitch) }

// only refuses every switch but the ones given.
func only(flags []string, allowed ...string) error {
	for _, f := range flags {
		if !slices.Contains(allowed, f) {
			return fmt.Errorf("switch %q is not allowed: the assembler takes only %s", f, strings.Join(allowed, " and "))
		}
	}
	return nil
}
