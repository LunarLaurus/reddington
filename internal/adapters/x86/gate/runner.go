package gate

import (
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
)

// Runner runs a compiler command. Production uses ExecRunner; tests inject a stub that writes a fixed object.
type Runner interface {
	// Run executes name with args, without a shell, and returns the combined standard output and error.
	Run(ctx context.Context, name string, args []string) ([]byte, error)
}

// ExecRunner runs commands with os/exec. No shell is involved, so no argument is ever interpreted by one.
type ExecRunner struct{}

// Run implements Runner.
func (ExecRunner) Run(ctx context.Context, name string, args []string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...) //nolint:gosec // G204: the program is the pinned compiler, the switches passed the allow list, and no shell is involved
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = &out
	err := cmd.Run()
	return out.Bytes(), err
}

// family describes one compiler family's command line. Adding a compiler means adding one entry to families.
type family struct {
	// objFormat is the object format the family writes: "omf" or "coff".
	objFormat string
	// exe is the compiler path under the compiler directory; sep is the path separator to use.
	exe func(dir, sep string) string
	// args builds the argument list for compiling src into obj with the given switches. incs are the project's own include
	// directories, searched before the compiler's.
	args func(dir, obj, src, sep string, flags, incs []string) []string
	// allowed matches every switch the caller may pass. Anything else is refused, so a switch that names a file,
	// an include path, a macro, an assembler or a response file can never reach the compiler.
	allowed *regexp.Regexp
}

var families = map[string]family{
	"omf": {
		objFormat: "omf",
		exe:       func(dir, sep string) string { return dir + sep + "BIN" + sep + "BCC32.EXE" },
		args: func(dir, obj, src, sep string, flags, incs []string) []string {
			args := append([]string{"-c"}, flags...)
			for _, inc := range incs {
				args = append(args, "-I"+inc)
			}
			return append(args, "-I"+dir+sep+"INCLUDE", "-o"+obj, src)
		},
		allowed: borlandSwitches,
	},
	"coff": {
		objFormat: "coff",
		exe:       func(dir, sep string) string { return dir + sep + "bin" + sep + "cl.exe" },
		args: func(dir, obj, src, sep string, flags, incs []string) []string {
			args := append([]string{"/c"}, flags...)
			for _, inc := range incs {
				args = append(args, "/I"+inc)
			}
			return append(args, "/I"+dir+sep+"include", "/Fo"+obj, src)
		},
		allowed: msvcSwitches,
	},
}

// borlandSwitches lists the BCC32 switches that change code generation and nothing else: instruction set, optimisation,
// register variables, stack frame, alignment, calling convention, floating point, char signedness, string merging,
// RTTI, exceptions, template and virtual-table handling, and warnings. Left out on purpose: -I -L -D -U (paths and
// macros), -B -E -T (assembler), -S -P -H (assembly output, forced mode, pre-compiled headers), -o -n -e -l (names),
// -M -R (map and browser files), -W -tW (target type) and -g -j (limits that stop the compile).
var borlandSwitches = regexp.MustCompile(`^-(` + strings.Join([]string{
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

// msvcSwitches lists the cl.exe switches that change code generation only.
var msvcSwitches = regexp.MustCompile(`^[/-](` + strings.Join([]string{
	`O[12dxsty]-?`, `Ob[012]`, `O[gi]-?`, `Oy-?`,
	`G[3-6BdrzyFRSsX]-?`, `GX-?`, `GR-?`, `Gy-?`, `GF`,
	`M[LT]d?`, `MDd?`, `W[0-4]`, `w`, `Za`, `Ze`, `Zp(1|2|4|8|16)?`, `EHsc?`, `arch:[A-Za-z0-9]+`,
}, `|`) + `)$`)

// buildCommand returns the program and arguments for one compile. mode is "native" or "wine"; wine prefixes the program
// and writes every path the Windows compiler sees in Windows form.
func buildCommand(f family, mode, dir, obj, src string, flags, incs []string) (string, []string, error) {
	switch mode {
	case "", "native":
		dir, obj, src = filepath.ToSlash(dir), filepath.ToSlash(obj), filepath.ToSlash(src)
		slash := make([]string, len(incs))
		for i, inc := range incs {
			slash[i] = filepath.ToSlash(inc)
		}
		return f.exe(dir, "/"), f.args(dir, obj, src, "/", flags, slash), nil
	case "wine":
		dir, obj, src = WinePath(dir), WinePath(obj), WinePath(src)
		windows := make([]string, len(incs))
		for i, inc := range incs {
			windows[i] = WinePath(inc)
		}
		return "wine", append([]string{f.exe(dir, `\`)}, f.args(dir, obj, src, `\`, flags, windows)...), nil
	}
	return "", nil, fmt.Errorf("runner %q is not native or wine", mode)
}

// WinePath converts a path to the form a Windows program under Wine expects. An absolute Unix path becomes Z:\...
// (Wine maps the Unix root to drive Z:), a Windows drive path keeps its drive, and every separator becomes a backslash.
// A relative path is only given backslashes. Wine's own mapping is not run here, so this is a plain string conversion.
func WinePath(p string) string {
	p = filepath.ToSlash(p)
	if strings.HasPrefix(p, "/") {
		p = "Z:" + p
	}
	return strings.ReplaceAll(p, "/", `\`)
}

// checkFlags refuses every switch the family does not list.
func checkFlags(f family, flags []string) error {
	for _, fl := range flags {
		if !f.allowed.MatchString(fl) {
			return fmt.Errorf("compiler switch %q is not on the allowed list for this compiler", fl)
		}
	}
	return nil
}

// CheckSwitches reports whether every switch is on the allow list of the compiler family that writes objFormat ("omf" or
// "coff"; empty means "omf"). A generator uses it so that it never proposes a switch set the gate would refuse.
func CheckSwitches(objFormat string, switches []string) error {
	fam, ok := families[orDefault(objFormat, "omf")]
	if !ok {
		return fmt.Errorf("object format %q is not omf or coff", objFormat)
	}
	return checkFlags(fam, switches)
}
