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

// Executable returns the compiler's path under dir, joined with sep.
func (Family) Executable(dir, sep string) string { return dir + sep + "BIN" + sep + "BCC32.EXE" }

// Args builds the argument list for compiling src into obj with the given switches. incs are the project's own include
// directories, searched before the compiler's.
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

// switches lists the BCC32 switches that change code generation and nothing else: instruction set, optimisation, register
// variables, stack frame, alignment, calling convention, floating point, char signedness, string merging, RTTI, exceptions,
// template and virtual-table handling, and warnings. Left out on purpose: -I -L -D -U (paths and macros), -B -E -T
// (assembler), -S -P -H (assembly output, forced mode, pre-compiled headers), -o -n -e -l (names), -M -R (map and browser
// files), -W -tW (target type) and -g -j (limits that stop the compile).
var switches = regexp.MustCompile(`^-(` + strings.Join([]string{
	`[345]`,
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
