// Package msc16 is the 16-bit Microsoft C family of the x86 gate: Microsoft C/C++ 7.0 run as C7-R, a native recompilation of
// the original compiler (msc7.exe, with its toolset directory beside it), and the 16-bit OMF objects it writes. Its targets
// are 16-bit Windows programs (NE), matched by segment and offset.
package msc16

import (
	"regexp"
	"strings"

	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/omf"
)

// Family is the 16-bit Microsoft C family. The zero value is ready to use.
type Family struct{}

// Name returns "msc16".
func (Family) Name() string { return "msc16" }

// ObjFormat returns "omf".
func (Family) ObjFormat() string { return "omf" }

// Executable returns the compiler's path under dir, joined with sep. The toolset (BIN, INCLUDE, LIB) sits beside it in a
// directory named toolset, where the compiler finds it without any environment variable.
func (Family) Executable(dir, sep string) string { return dir + sep + "msc7.exe" }

// Args builds the argument list for compiling src into obj. Every path must be relative to the current directory: the
// compiler sees that directory as its drive D: and nothing outside it.
func (Family) Args(_, obj, src, _ string, flags, incs []string) []string {
	args := append([]string{"/c"}, flags...)
	for _, inc := range incs {
		args = append(args, "/I"+inc)
	}
	return append(args, "/Fo"+obj, src)
}

// RelativePaths reports that the gate must give this compiler paths relative to the current directory.
func (Family) RelativePaths() bool { return true }

// CheckSwitches refuses every switch the family does not allow.
func (Family) CheckSwitches(flags []string) error { return family.CheckSwitches(switches, flags) }

// Parse reads a 16-bit OMF object.
func (Family) Parse(raw []byte) (*object.Object, error) { return omf.Parse(raw) }

// AddressFromName reads the address a name spells, by the rule the families share.
func (Family) AddressFromName(name string) (uint32, bool) { return family.AddressFromName(name) }

// switches lists the C 7.0 switches that change code generation only: memory model, processor, calling convention and
// prologue, optimisation, packing, floating point, char sign and warnings.
var switches = regexp.MustCompile(`^[/-](` + strings.Join([]string{
	`A[SMCLH]`, `G[0-3]`, `G[scrdxwW]`, `GA`, `GD`, `GE[a-z]*`, `Gt[0-9]*`,
	`O[dxsta12iwlegcnpzbv0-9]+`, `Zp[124]?`, `Z[ae]`, `FP[ica](87)?`, `W[0-4X]`, `w`, `J`, `f-?`,
}, `|`) + `)$`)
