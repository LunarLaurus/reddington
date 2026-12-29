package family

import (
	"fmt"
	"sort"
	"strings"
)

// Profile is one version of one compiler family. A runnable profile has a family package that can compile with it; a frame
// is a compiler the project knows by name, recorded so that a request for it is refused with a reason instead of guessed at.
type Profile struct {
	// ID names the profile on the command line (--compiler) and in a project's config, for example "msvc-7.1".
	ID string
	// Family is the family package that compiles for this profile ("borland", "msvc"), or the family's name for a frame.
	Family string
	// Dialect names how a function is spelled for this compiler: one of the Dialect constants. The lift package defines
	// each.
	Dialect string
	// ObjFormat is the object format the compiler writes: "omf" or "coff"; empty when not known.
	ObjFormat string
	// Product is the compiler's own name and version, for messages.
	Product string
	// Runnable is true when the gate can compile with this profile.
	Runnable bool
	// Default marks the profile --obj-format chooses when no --compiler is given. One per object format.
	Default bool
	// CompIDs are the @comp.id values the profile's C and C++ compilers write into an object, measured by compiling with the
	// profile's own compiler. A target linked by Microsoft's linker lists the comp.id of every object kind in its Rich header,
	// so a target whose header has none of them was not built by this compiler. Empty when the compiler writes none.
	CompIDs []uint32
	// NoStamp marks a compiler measured to write no @comp.id at all (Visual C++ 5.0). The gate then refuses an object that
	// carries one, which is what ties such a profile to the compiler that ran.
	NoStamp bool
	// Required are the files that must sit beside the compiler executable, compared without regard to case. A compiler
	// directory that lacks one fails every compile without a message, so the gate checks them first and names the one missing.
	Required []string
	// Note says what is known about the profile, or why a frame is not runnable.
	Note string
	// Target is the executable format the compiler's programs use: empty for a 32-bit PE program, "ne" for a 16-bit
	// Windows program, which the gate matches by segment and offset.
	Target string
	// Contexts are sets of standard headers to try a source below, for a compiler whose choice between equals depends on how
	// many names were declared before the function. Every set gives another count. Empty for a compiler without that habit.
	Contexts [][]string
	// VariedSets is true for a profile whose function sources declare their own switch set in the header, which the
	// flags generator varies one switch at a time, so that a project with no matched set of its own can still be
	// searched.
	VariedSets bool
	// Programs are the files under the compiler directory that run this compiler, in the order the gate tries them, when
	// neither --compiler-program nor the profile's variable (ProgramEnv) names one. Empty means the family's own list.
	Programs []Program
}

// PE reports whether the profile's programs are 32-bit PE executables, the ones the code map and the scaffold read.
func (p Profile) PE() bool { return p.Target == "" }

// headerSets splits lists of header names.
func headerSets(lists ...string) [][]string {
	out := make([][]string, len(lists))
	for i, l := range lists {
		for _, h := range strings.Fields(l) {
			out[i] = append(out[i], h+".h")
		}
	}
	return out
}

// The dialects a profile can name: how a function is spelled for the compiler, which the lift package defines. They are
// named here, in the catalog, so that a profile says which one it has and no lookup guesses it from the start of its
// id.
const (
	// DialectBorland is a Borland compiler with bool.
	DialectBorland = "borland"
	// DialectBorlandPrebool is a Borland compiler from before bool (Borland C++ 4.x and Turbo C).
	DialectBorlandPrebool = "borland-prebool"
	// DialectMSVC is a Visual C++ compiler with bool.
	DialectMSVC = "msvc"
	// DialectMSVCPrebool is a Visual C++ compiler that has no bool of its own: before 4.2 it is not a word at all,
	// and in 4.x it is a name for int that the headers define.
	DialectMSVCPrebool = "msvc-prebool"
	// DialectMSC is Microsoft C before Visual C++: no bool, and string functions that need telling to be instructions.
	DialectMSC = "msc"
	// DialectGeneric is a compiler nothing is known of that a draft is spelled for.
	DialectGeneric = "generic"
)

// frameIn returns the constructor of the frames of a dialect: a compiler known by name only.
func frameIn(dialect string) func(id, family, format, product, note string) Profile {
	return func(id, family, format, product, note string) Profile {
		return Profile{ID: id, Family: family, Dialect: dialect, ObjFormat: format, Product: product, Note: note}
	}
}

var (
	borlandFrame    = frameIn(DialectBorland)
	oldBorlandFrame = frameIn(DialectBorlandPrebool)
	msvcFrame       = frameIn(DialectMSVC)
	oldMsvcFrame    = frameIn(DialectMSVCPrebool)
	mscFrame        = frameIn(DialectMSC)
	genericFrame    = frameIn(DialectGeneric)
)

const (
	notStaged = "named from the compiler catalogue; no copy has been run through the gate"
	bit16     = "a 16-bit compiler with no staged copy: of the 16-bit compilers the gate runs only msc-7.0"
)

var vc6Files = []string{"C1.DLL", "C1XX.DLL", "C2.DLL", "MSPDB60.DLL"}

// Profiles lists every compiler profile the gate knows. Runnable profiles carry only measured facts; frames carry a name.
var Profiles = []Profile{
	// Borland. The generic profile is today's behaviour: any BCC32 in the compiler directory, no version evidence.
	{ID: "borland", Family: "borland", Dialect: DialectBorlandPrebool, ObjFormat: "omf",
		Product: "Borland C++ (BCC32), version not stated", Runnable: true,
		Default: true, Note: "the compiler directory decides the version; Borland writes no Rich header"},
	{ID: "borland-4.52", Family: "borland", Dialect: DialectBorlandPrebool, ObjFormat: "omf",
		Product: "Borland C++ 4.52 for Win32", Runnable: true,
		Note:     "measured: the BCC32.EXE this was run with prints this banner",
		Programs: []Program{{Path: "BIN/BCC32.EXE"}, {Path: "BIN/bcc452-r.exe", Recompiled: true}, {Path: "BIN/bcc452-r", Recompiled: true}}},
	{ID: "borland-4.02", Family: "borland", Dialect: DialectBorlandPrebool, ObjFormat: "omf",
		Product: "Borland C++ 4.02 for Win32", Runnable: true,
		Note:     "measured: the BCC32.EXE on the Borland C++ 4.0 CD prints this banner",
		Programs: []Program{{Path: "BIN/BCC32.EXE"}, {Path: "BIN/bcc402-r.exe", Recompiled: true}, {Path: "BIN/bcc402-r", Recompiled: true}}},
	oldBorlandFrame("borland-4.0", "borland", "omf", "Borland C++ 4.0", notStaged),
	oldBorlandFrame("borland-4.5", "borland", "omf", "Borland C++ 4.5", notStaged),
	oldBorlandFrame("borland-4.51", "borland", "omf", "Borland C++ 4.51", notStaged),
	borlandFrame("borland-5.0", "borland", "omf", "Borland C++ 5.0", notStaged),
	borlandFrame("borland-5.01", "borland", "omf", "Borland C++ 5.01", notStaged),
	borlandFrame("borland-5.02", "borland", "omf", "Borland C++ 5.02 (bcc32 5.2)", notStaged),
	borlandFrame("cbuilder-1", "borland", "omf", "C++Builder 1", notStaged),
	borlandFrame("cbuilder-3", "borland", "omf", "C++Builder 3 (bcc32 5.3)", notStaged),
	borlandFrame("cbuilder-4", "borland", "omf", "C++Builder 4", notStaged),
	borlandFrame("cbuilder-5", "borland", "omf", "C++Builder 5", notStaged),
	borlandFrame("cbuilder-6", "borland", "omf", "C++Builder 6", notStaged),
	borlandFrame("bcc-5.5", "borland", "omf", "Borland C++ 5.5 free command-line tools", notStaged),
	borlandFrame("bcc-5.5.1", "borland", "omf", "Borland C++ 5.5.1 free command-line tools", notStaged),
	oldBorlandFrame("borland-cpp-2.0", "borland", "omf", "Borland C++ 2.0", bit16),
	oldBorlandFrame("borland-cpp-3.1", "borland", "omf", "Borland C++ 3.1", bit16),
	oldBorlandFrame("turbo-c-2.0", "borland", "omf", "Turbo C 2.0", bit16),
	oldBorlandFrame("turbo-c-3.1", "borland", "omf", "Turbo C / Turbo C++ 3.1", bit16),

	// Microsoft. The generic profile is today's behaviour: any cl.exe in the compiler directory, no version evidence.
	{ID: "msvc", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product: "Microsoft Visual C++ (cl.exe), version not stated", Runnable: true,
		Default: true, Note: "the compiler directory decides the version"},
	// Visual C++ 6.0 builds are named by their c2.dll build, which is what @comp.id records: several of them share one
	// CL.EXE (12.00.8804), and a CL.EXE that says 8168 was measured stamping 8447.
	{ID: "msvc-6.0-sp5pp", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product:  "Visual C++ 6.0 SP5 with Processor Pack 5 (c2.dll 13.00.9044)",
		Runnable: true, CompIDs: []uint32{0x00302354, 0x00312354}, Required: vc6Files,
		Note: "comp.id measured with a staged copy: C 0x30 and C++ 0x31, build 9044"},
	{ID: "msvc-6.0-8966", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product:  "Visual C++ 6.0, c2.dll 12.00.8966",
		Runnable: true, CompIDs: []uint32{0x000a2306, 0x000b2306}, Required: vc6Files,
		Note: "comp.id measured with a staged copy: C 0x0a and C++ 0x0b, build 8966 (C1XX 12.00.8964)"},
	{ID: "msvc-6.0-8799", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product:  "Visual C++ 6.0, c2.dll 12.00.8799",
		Runnable: true, CompIDs: []uint32{0x000a225f, 0x000b225f}, Required: vc6Files,
		Note: "comp.id measured with a staged copy: C 0x0a and C++ 0x0b, build 8799 (C1XX 12.00.8867)"},
	{ID: "msvc-6.0-8447", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product:  "Visual C++ 6.0, c2.dll 12.00.8447",
		Runnable: true, CompIDs: []uint32{0x000a20ff, 0x000b20ff}, Required: vc6Files,
		Note: "comp.id measured with a staged copy: C 0x0a and C++ 0x0b, build 8447 (CL.EXE 12.00.8168, C1XX 12.00.8472)"},
	{ID: "msvc-7.1", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product:  "Visual C++ .NET 2003 (cl 13.10.3077)",
		Runnable: true, CompIDs: []uint32{0x005f0c05, 0x00600c05},
		Required: []string{"c1.dll", "c1xx.dll", "c2.dll", "mspdb71.dll"},
		Note:     "comp.id measured with a staged copy: C 0x5f and C++ 0x60, build 3077"},
	{ID: "msvc-6.0-8168", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product:  "Visual C++ 6.0, the release build (12.00.8168)",
		Runnable: true, CompIDs: []uint32{0x000a1fe8, 0x000b1fe8}, Required: vc6Files,
		Note: "comp.id measured with the compiler tree of the Visual Studio 6.0 disc: C 0x0a and C++ 0x0b, build 8168 " +
			"(C1, C1XX, C2 and CL 12.00.8168, LINK 6.00.8168)"},
	msvcFrame("msvc-6.0", "msvc", "coff", "Visual C++ 6.0, other service packs", notStaged),
	oldMsvcFrame("msvc-2.0", "msvc", "coff", "Visual C++ 2.0", notStaged),
	oldMsvcFrame("msvc-4.0", "msvc", "coff", "Visual C++ 4.0", notStaged),
	{ID: "msvc-4.1", Family: "msvc", Dialect: DialectMSVCPrebool, ObjFormat: "coff",
		Product:  "Visual C++ 4.1 (cl 10.10.6038)",
		Runnable: true, NoStamp: true, Required: []string{"c1.exe", "c1xx.exe", "c2.exe", "mspdb41.dll"},
		Note: "measured with a staged copy under wine: CL.EXE prints 10.10.6038, and its object carries no @comp.id, so a " +
			"target built by it cannot be checked against the build"},
	oldMsvcFrame("msvc-4.2", "msvc", "coff", "Visual C++ 4.2", notStaged),
	{ID: "msvc-5.0-sp3", Family: "msvc", Dialect: DialectMSVC, ObjFormat: "coff",
		Product:  "Visual C++ 5.0 SP3 (cl 11.00.7022, c1xx and c2 11.00.7303)",
		Runnable: true, NoStamp: true, Required: []string{"c1.dll", "c1xx.dll", "c2.exe", "mspdb50.dll"},
		Contexts: headerSets("stdio", "stdio stdlib", "stdio stdlib string", "string", "stdlib", "stdio string", "stdlib string",
			"stdio stdlib string ctype", "stdio stdlib string memory", "stdio stdlib string malloc", "stdio stdlib string limits",
			"stdio stdlib string time", "stdio stdlib string io", "stdio stdlib string ctype io", "stdio stdlib string errno",
			"stdio stdlib string signal", "stdio stdlib string process", "stdio stdlib string stdarg", "stdio stdlib string math",
			"stdio stdlib string ctype io process", "stdio stdlib string ctype malloc io process", "stddef"),
		Note: "measured with a staged copy: its compiler writes no @comp.id, so a target's Rich header lists only the linker " +
			"(5.10.7303) and cvtres and the build cannot be checked against the target"},
	msvcFrame("msvc-7.0", "msvc", "coff", "Visual C++ .NET 2002 (cl 13.00.9466)", notStaged),
	msvcFrame("msvc-8.0", "msvc", "coff", "Visual C++ 2005", notStaged),
	msvcFrame("msvc-9.0", "msvc", "coff", "Visual C++ 2008", notStaged),
	msvcFrame("msvc-10.0", "msvc", "coff", "Visual C++ 2010", notStaged),
	msvcFrame("msvc-11.0", "msvc", "coff", "Visual C++ 2012", notStaged),
	{ID: "msc-6.0-386", Family: "msc386", Dialect: DialectMSC, ObjFormat: "omf",
		Product: "Microsoft 386 C Compiler 6.00.081 (Win32 preview of December 1991)", Runnable: true,
		Note:     "measured: the CL386.EXE of the preview prints this banner; code built with it matches functions of the C 7.0 passes",
		Required: []string{"toolset"},
		Programs: []Program{{Path: "BIN/cl386-600-r.exe", Recompiled: true}, {Path: "BIN/cl386-600-r", Recompiled: true}}},
	{ID: "masm-5.nt", Family: "masm386", Dialect: DialectGeneric, ObjFormat: "omf",
		Product:  "Microsoft Macro Assembler 5.NT.02 (MASM386 of the NT previews)",
		Runnable: true, Required: []string{"toolset"},
		Note:     "for functions written by hand in assembly: sources are .asm files that state instructions only",
		Programs: []Program{{Path: "BIN/masm386-r.exe", Recompiled: true}, {Path: "BIN/masm386-r", Recompiled: true}}},
	{ID: "masm-5.10", Family: "masm16", Dialect: DialectGeneric, ObjFormat: "omf", Target: "ne",
		Product:  "Microsoft Macro Assembler 5.10, run as ms-masm-5.10-r, Anachron-R's native recompilation",
		Runnable: true, Required: []string{"toolset"},
		Note:     "16-bit functions written by hand: .asm sources that state instructions only, judged by the program's bytes; unit-tested only, not yet run with the assembler",
		Programs: []Program{{Path: "ms-masm-5.10-r.exe", Recompiled: true}, {Path: "ms-masm-5.10-r", Recompiled: true}}},
	{ID: "masm-6.15", Family: "ml16", Dialect: DialectGeneric, ObjFormat: "omf", Target: "ne",
		Product:  "Microsoft Macro Assembler 6.15 (ML.EXE), run as ms-masm-6.15-r, Anachron-R's native recompilation",
		Runnable: true, Required: []string{"toolset"},
		Note:     "16-bit functions written by hand: .asm sources that state instructions only, judged by the program's bytes; unit-tested only, not yet run with the assembler",
		Programs: []Program{{Path: "ms-masm-6.15-r.exe", Recompiled: true}, {Path: "ms-masm-6.15-r", Recompiled: true}}},
	{ID: "msc-7.0", Family: "msc16", Dialect: DialectMSC, ObjFormat: "omf", Target: "ne",
		Runnable: true, VariedSets: true, Required: []string{"toolset"},
		Product: "Microsoft C/C++ 7.0 (retail, 1992), run as msc7-r, Anachron-R's native recompilation",
		Note:    "16-bit Windows (NE) targets, matched by segment and offset; measured on SIMANTW.EXE with /AM /G2 /Ox /Gs",
		// msc7 and msc7.exe are the builds made before Anachron-R named its programs with -r.
		Programs: []Program{{Path: "msc7-r.exe", Recompiled: true}, {Path: "msc7-r", Recompiled: true},
			{Path: "msc7.exe", Recompiled: true}, {Path: "msc7", Recompiled: true}}},
	oldMsvcFrame("msvc-1.5", "msvc", "", "Visual C++ 1.5", bit16),
	oldMsvcFrame("msvc-1.52", "msvc", "", "Visual C++ 1.52", bit16),
	mscFrame("msc-5.1", "msvc", "", "Microsoft C 5.1", bit16),
	mscFrame("msc-6.0", "msvc", "", "Microsoft C 6.0", bit16),
	mscFrame("quickc", "msvc", "", "Microsoft QuickC", bit16),

	// Families with no package yet. Watcom and the Symantec line write OMF, GCC writes COFF on Windows.
	genericFrame("watcom-9.5", "watcom", "omf", "Watcom C/C++ 9.5", notStaged),
	genericFrame("watcom-10.0", "watcom", "omf", "Watcom C/C++ 10.0", notStaged),
	genericFrame("watcom-10.0a", "watcom", "omf", "Watcom C/C++ 10.0a", notStaged),
	genericFrame("watcom-10.5", "watcom", "omf", "Watcom C/C++ 10.5", notStaged),
	genericFrame("watcom-10.6", "watcom", "omf", "Watcom C/C++ 10.6", notStaged),
	genericFrame("watcom-11.0", "watcom", "omf", "Watcom C/C++ 11.0", notStaged),
	genericFrame("watcom-11.0c", "watcom", "omf", "Watcom C/C++ 11.0c", notStaged),
	genericFrame("open-watcom", "watcom", "omf", "Open Watcom C/C++", notStaged),
	genericFrame("watcom-6.5", "watcom", "omf", "Watcom C 6.5", bit16),
	genericFrame("watcom-8.5", "watcom", "omf", "Watcom C/386 8.5",
		"a DOS-extender compiler: the gate matches PE executables only"),
	genericFrame("digital-mars", "dmc", "omf", "Digital Mars C/C++", notStaged),
	genericFrame("symantec-cpp", "dmc", "omf", "Symantec C++", notStaged),
	genericFrame("zortech-cpp", "dmc", "omf", "Zortech C++", notStaged),
	genericFrame("visualage-cpp", "visualage", "", "IBM VisualAge C++", notStaged),
	genericFrame("mingw-gcc", "gcc", "coff", "MinGW GCC", notStaged),
	genericFrame("djgpp", "gcc", "", "DJGPP GCC",
		"a DOS compiler writing COFF-GO32 executables: the gate matches PE executables only"),
}

// Lookup finds a profile by ID.
func Lookup(id string) (Profile, bool) {
	for _, p := range Profiles {
		if p.ID == id {
			return p, true
		}
	}
	return Profile{}, false
}

// ForCompilerID finds the profile of a config's compiler_id. The id is a profile id (exact is true), or a name that begins with
// a family's own ("borland-cpp-4.5", "msvc-9.9"), which finds that family's default profile (exact is false). ok is false for
// any other name, which has no family whose switches or object format are known.
func ForCompilerID(id string) (p Profile, exact, ok bool) {
	if p, found := Lookup(id); found {
		return p, true, true
	}
	for _, d := range Profiles {
		if d.Default && (id == d.Family || strings.HasPrefix(id, d.Family+"-")) {
			return d, false, true
		}
	}
	return Profile{}, false, false
}

// DefaultFor returns the default profile for an object format, the one --obj-format chooses.
func DefaultFor(format string) (Profile, error) {
	for _, p := range Profiles {
		if p.Default && p.ObjFormat == format {
			return p, nil
		}
	}
	return Profile{}, fmt.Errorf("object format %q is not omf or coff", format)
}

// IDs returns every profile ID, sorted, for help text and errors.
func IDs() []string {
	ids := make([]string, len(Profiles))
	for i, p := range Profiles {
		ids[i] = p.ID
	}
	sort.Strings(ids)
	return ids
}
