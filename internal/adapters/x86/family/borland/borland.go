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

// RecompiledEnv returns the environment the Anachron-R builds of BCC32 and CPP32 need: the Borland folder (the one
// holding BIN, INCLUDE and LIB), which both programs map as drive C:. bcc*-r reads it from BORLAND, cpp32-r from TOOLSET.
func (Family) RecompiledEnv(dir string) []string { return []string{"BORLAND=" + dir, "TOOLSET=" + dir} }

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

// Preprocess turns the compile command into one of CPP32, Borland's preprocessor beside BCC32, which starts every line
// of its output with the file and line. It reads the same BCC32.CFG in the current directory as the compiler does.
func (Family) Preprocess(recompiled bool, args []string, out string) (string, []string, bool) {
	program := "CPP32.EXE"
	if recompiled {
		program = "cpp32-r"
	}
	var pp []string
	for _, a := range args {
		switch {
		case a == "-c":
		case strings.HasPrefix(a, "-o"):
			pp = append(pp, "-o"+out)
		default:
			pp = append(pp, a)
		}
	}
	return program, pp, true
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
