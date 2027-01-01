// Package msvc is the Microsoft Visual C++ family of the x86 gate: cl.exe, its switches, and the COFF objects it writes. It is
// not supported yet: docs/X86.md lists what is still to do.
package msvc

import (
	"regexp"
	"strconv"
	"strings"

	"reddington/internal/adapters/x86/coff"
	"reddington/internal/adapters/x86/demangle"
	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/object"
	"reddington/internal/adapters/x86/pe"
)

// Family is the Microsoft compiler family. The zero value is ready to use.
type Family struct{}

// Name returns "msvc".
func (Family) Name() string { return "msvc" }

// ObjFormat returns "coff", the format cl.exe writes.
func (Family) ObjFormat() string { return "coff" }

// Programs returns the program a Visual C++ compiler directory runs when the profile names none: the original cl.exe.
func (Family) Programs() []family.Program { return []family.Program{{Path: "bin/cl.exe"}} }

// RecompiledEnv returns the environment an Anachron-R build of Visual C++ needs: TOOLSET names the compiler folder (the one
// that holds BIN and INCLUDE), which the program sees as its drive C:.
func (Family) RecompiledEnv(dir string) []string { return []string{"TOOLSET=" + dir} }

// Args builds the argument list for compiling src into obj with the given switches. incs are the project's own include
// directories, searched before the compiler's.
func (Family) Args(dir, obj, src, sep string, flags, incs []string) []string {
	args := append([]string{"/c"}, flags...)
	for _, inc := range incs {
		args = append(args, "/I"+inc)
	}
	return append(args, "/I"+dir+sep+"include", "/Fo"+obj, src)
}

// Preprocess turns the compile command into one that writes the preprocessed source, with #line markers, to the
// standard output. The same program does it.
func (Family) Preprocess(_ bool, args []string, _ string) (string, []string, bool) {
	return "", family.PreprocessToOutput(args), false
}

// CheckSwitches refuses every switch the family does not allow.
func (Family) CheckSwitches(flags []string) error { return family.CheckSwitches(switches, flags) }

// Parse reads an i386 COFF object.
func (Family) Parse(raw []byte) (*object.Object, error) { return coff.Parse(raw) }

// Demangle reads a Visual C++ decorated name; with ClassRecords, OperatorNew and NewSites it makes the family a
// family.ClassReader.
func (Family) Demangle(name string) (demangle.Symbol, error) { return demangle.Parse(name) }

// ClassRecords reads the classes the program's run-time type information holds (built with /GR).
func (Family) ClassRecords(img *pe.Image) ([]family.ClassRecord, error) { return ReadRTTI(img) }

// VTableSlots reads the code addresses of the virtual function table at va.
func (Family) VTableSlots(img *pe.Image, va uint32) []uint32 { return VTableSlots(img, va) }

// OperatorNew finds operator new by its exported and imported names.
func (Family) OperatorNew(exports []pe.Export, imports map[uint32]string) (direct, slots map[uint32]bool) {
	return OperatorNew(exports, imports)
}

// OperatorNewCandidates counts the calls of the form "push N; call F; add esp,4" by target.
func (Family) OperatorNewCandidates(img *pe.Image) map[uint32]int { return NewCandidates(img) }

// NewSites finds the new-expressions that call a constructor on the block.
func (Family) NewSites(img *pe.Image, direct, slots map[uint32]bool) ([]family.NewSite, error) {
	return NewSites(img, direct, slots)
}

var _ family.ClassReader = Family{}

// AddressFromName reads the address a name spells, by the shared rule after Microsoft's special-member prefix is
// reduced to the single ? an ordinary name starts with: a constructor, destructor, operator new or delete of a class named
// after an address is ??0, ??1, ??2 or ??3 (and ??_G, ??_E and the like) followed by the class name.
func (Family) AddressFromName(name string) (uint32, bool) {
	if m := tableRe.FindStringSubmatch(name); m != nil {
		a, err := strconv.ParseUint(m[1], 16, 32)
		return uint32(a), err == nil
	}
	return family.AddressFromName(withoutSpecialPrefix(name))
}

// tableRe matches the only virtual table of a class named after that table's address: ??_7vt_00403000@@6B@. A class with
// several bases has one table per base at different addresses, so those names are left to the symbol map.
var tableRe = regexp.MustCompile(`^\?\?_7vt_([0-9a-fA-F]{8})@@6B@$`)

// withoutSpecialPrefix turns "??0Name@@..." into "?Name@@...": the two question marks and the one-character code (a digit or
// a capital letter, or an underscore and one such character) become one question mark. Any other name is returned as it is.
func withoutSpecialPrefix(name string) string {
	rest, ok := strings.CutPrefix(name, "??")
	if !ok || rest == "" {
		return name
	}
	code := 1
	if rest[0] == '_' {
		code = 2
	}
	if len(rest) <= code {
		return name
	}
	for _, c := range []byte(rest[:code]) {
		if c != '_' && (c < '0' || c > '9') && (c < 'A' || c > 'Z') {
			return name
		}
	}
	return "?" + rest[code:]
}

// AbsoluteSymbol returns the value of a symbol the run-time library defines as an absolute number, the same in every
// program: __except_list, the offset 0 of the exception list in the thread information block (fs:[__except_list]).
func (Family) AbsoluteSymbol(name string) (uint32, bool) {
	if name == "__except_list" {
		return 0, true
	}
	return 0, false
}

// switches lists the cl.exe switches that change code generation only.
var switches = regexp.MustCompile(`^[/-](` + strings.Join([]string{
	`O[12dxsty]-?`, `Ob[012]`, `O[agiw]-?`, `Oy-?`,
	`G[3-6BdrzyFRSsX]-?`, `GX-?`, `GR-?`, `Gy-?`, `GF`,
	`M[LT]d?`, `MDd?`, `W[0-4]`, `w`, `Za`, `Ze`, `Zp(1|2|4|8|16)?`, `EHsc?`, `arch:[A-Za-z0-9]+`,
}, `|`) + `)$`)
