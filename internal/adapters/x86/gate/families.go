package gate

import (
	"reddington/internal/adapters/x86/family"
	"reddington/internal/adapters/x86/family/borland"
	"reddington/internal/adapters/x86/family/masm16"
	"reddington/internal/adapters/x86/family/masm386"
	"reddington/internal/adapters/x86/family/msc16"
	"reddington/internal/adapters/x86/family/msc386"
	"reddington/internal/adapters/x86/family/msvc"
	"reddington/internal/adapters/x86/object"
)

// compilerFamily is what the gate needs from a compiler family. Each family lives in its own package under
// internal/adapters/x86/family and owns only what differs between compilers; the comparison works on the format-neutral object
// model and stays here.
type compilerFamily interface {
	// Name is the family's name, for example "borland".
	Name() string
	// ObjFormat is the object format the family writes: "omf" or "coff".
	ObjFormat() string
	// Programs are the files under the compiler directory that run the family's compiler, for a profile that names none.
	Programs() []family.Program
	// RecompiledEnv is the environment an Anachron-R build of the family's compiler needs, given the compiler directory.
	RecompiledEnv(dir string) []string
	// Args builds the argument list for compiling src into obj with the given switches and the project's include
	// directories. dir is the compiler directory as the program sees it ("C:" for a recompiled build).
	Args(dir, obj, src, sep string, flags, incs []string) []string
	// CheckSwitches refuses every switch the family does not allow.
	CheckSwitches(flags []string) error
	// Parse reads an object the family's compiler wrote.
	Parse(raw []byte) (*object.Object, error)
	// AddressFromName reads the address a name decorated by this family spells, as in fn_0043f799.
	AddressFromName(name string) (uint32, bool)
}

// sourceChecker is a family with rules of its own for what a source may hold, beyond those every source is held to.
type sourceChecker interface {
	CheckSource(path string, src []byte) error
}

// shortNamed is a family whose program opens only 8.3 names, so it is run beside a copy of its source under one.
type shortNamed interface {
	ShortNames() bool
}

// families lists the compiler families by name. This is the only place in the gate that knows which families exist.
var families = map[string]compilerFamily{
	"borland": borland.Family{},
	"masm16":  masm16.Family{},
	"masm386": masm386.Family{},
	"ml16":    masm16.ML{},
	"msvc":    msvc.Family{},
	"msc16":   msc16.Family{},
	"msc386":  msc386.Family{},
}

// familyFor returns the family of the default profile for objFormat ("omf" or "coff"; empty means "omf"), which is how
// --obj-format chooses the compiler when no --compiler profile is named.
func familyFor(objFormat string) (compilerFamily, error) {
	_, fam, err := profileFor("", objFormat)
	return fam, err
}

// HasFamily reports whether the gate has a compiler family of this name, and so rules for its switches.
func HasFamily(name string) bool {
	_, ok := families[name]
	return ok
}

// CheckSwitchesFor is CheckSwitches with the compiler the gate would choose: a named runnable profile (--compiler), else the
// default of objFormat. A generator uses it to agree with the gate on the allow list.
func CheckSwitchesFor(compiler, objFormat string, switches []string) error {
	_, fam, err := profileFor(compiler, objFormat)
	if err != nil {
		return err
	}
	return fam.CheckSwitches(switches)
}

// CheckSwitches reports whether every switch is on the allow list of the compiler family that writes objFormat ("omf" or
// "coff"; empty means "omf"). A generator uses it so that it never proposes a switch set the gate would refuse.
func CheckSwitches(objFormat string, switches []string) error {
	fam, err := familyFor(objFormat)
	if err != nil {
		return err
	}
	return fam.CheckSwitches(switches)
}
