// Package msc16 is the 16-bit Microsoft C family of the x86 gate: Microsoft C/C++ 7.0 run as msc7-r, Anachron-R's native
// recompilation of the original compiler (the compiler directory holds the program and its toolset directory), and the
// 16-bit OMF objects it writes. Its targets are 16-bit Windows programs (NE), matched by segment and offset.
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

// AllowsBasedExterns reports true: the 16-bit gate checks that a __based(__segname(...)) extern lies in the segment the
// program loads for its name, so a source may declare one.
func (Family) AllowsBasedExterns() bool { return true }

// ObjFormat returns "omf".
func (Family) ObjFormat() string { return "omf" }

// Programs returns nothing: each profile of the family names its own programs (msc-7.0: msc7-r.exe and the others).
func (Family) Programs() []family.Program { return nil }

// RecompiledEnv returns the environment the recompiled compiler needs: TOOLSET names the toolset (BIN, INCLUDE, LIB) in
// the directory named toolset inside the compiler directory, wherever the program itself is.
func (Family) RecompiledEnv(dir string) []string { return []string{"TOOLSET=" + dir + "/toolset"} }

// Args builds the argument list for compiling src into obj. Every path must be relative to the current directory: the
// compiler sees that directory as its drive D: and nothing outside it.
func (Family) Args(_, obj, src, _ string, flags, incs []string) []string {
	args := append([]string{"/c"}, flags...)
	for _, inc := range incs {
		args = append(args, "/I"+inc)
	}
	return append(args, "/Fo"+obj, src)
}

// Preprocess turns the compile command into one that writes the preprocessed source, with #line markers, to the
// standard output. The same program does it.
func (Family) Preprocess(_ bool, args []string, _ string) (string, []string, bool) {
	return "", family.PreprocessToOutput(args), false
}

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
