// Package borland is the Borland C++ 4.5x family of the x86 gate: BCC32, its switches, and the OMF objects it writes.
package borland

import (
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/omf"
)

// Family is the Borland compiler family. The zero value is ready to use.
type Family struct{}

// Name returns "borland".
func (Family) Name() string { return "borland" }

// ObjFormat returns "omf", the format BCC32 writes.
func (Family) ObjFormat() string { return "omf" }

// Programs returns the program a Borland compiler directory runs when the profile names none: the original BCC32.
func (Family) Programs() []family.Program { return []family.Program{{Path: "BIN/BCC32.EXE"}} }

// RecompiledEnv returns the environment an Anachron-R build of BCC32 needs: BORLAND names the Borland folder (the one
// holding BIN, INCLUDE and LIB), which the program maps as its drive C:.
func (Family) RecompiledEnv(dir string) []string { return []string{"BORLAND=" + dir} }

// Args builds the argument list for compiling src into obj with the given switches. incs are the project's own include
// directories, searched before the compiler's. dir is the compiler directory as the program sees it: the folder for the
// original BCC32, "C:" for a recompiled one.
func (Family) Args(dir, obj, src, sep string, flags, incs []string) []string {
	args := append([]string{"-c"}, flags...)
	for _, inc := range incs {
		args = append(args, "-I"+inc)
	}
	return append(args, "-I"+dir+sep+"INCLUDE", "-o"+obj, src)
}

// CheckSwitches refuses every switch the family does not allow.
func (Family) CheckSwitches(flags []string) error { return family.CheckSwitches(switches, flags) }

// Parse reads an OMF object.
func (Family) Parse(raw []byte) (*object.Object, error) { return omf.Parse(raw) }

// AddressFromName reads the address a Borland-decorated name spells ("@fn_0043f799$qv", "_g_00494af4").
func (Family) AddressFromName(name string) (uint32, bool) { return family.AddressFromName(name) }

// switches lists the BCC32 switches that change code generation and nothing else: instruction set, optimisation (-G for
// speed included), register variables, stack frame, alignment, calling convention, floating point, char signedness,
// string merging, RTTI, exceptions, template and virtual-table handling, and warnings. Left out on purpose: -I -L -D -U
// (paths and macros), -B -E -T (assembler), -S -P -H (assembly output, forced mode, pre-compiled headers), -o -n -e -l
// (names), -M -R (map and browser files), -W -tW (target type) and -g -j (limits that stop the compile).
var switches = regexp.MustCompile(`^-(` + strings.Join([]string{
	`[345]`, `G`,
	`O([12dxst]|-?[abcegilmpvzIWS])?`,
	`r-?`, `rd`,
	`k-?`, `x-?`, `xp-?`, `xd-?`, `RT-?`,
	`p-?`, `pr`, `pc`, `ps`,
	`a[1248]?-?`,
	`K2?-?`, `d-?`, `b-?`, `u-?`, `N-?`, `C-?`, `A-?`, `Z-?`,
	`f-?`, `ff-?`, `fp-?`, `f87`, `f287`,
	`v-`, `vi-?`, `V[0-9a-z]?-?`, `Jg-?`,
	`w`, `w-`, `w-?[a-z]{3}`,
}, `|`) + `)$`)
