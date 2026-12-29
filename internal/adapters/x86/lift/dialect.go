package lift

import (
	"strings"

	"reddington/internal/adapters/x86/family"
)

// Dialect is how one compiler wants a function spelled. The reading of the machine code is shared; what differs between
// compilers is here, so that one compiler's habit is never tried on another's program.
type Dialect struct {
	Name string
	// DeadJump writes a jump to the next instruction as a return with dead code behind it.
	DeadJump bool
	// Arguments uses an argument where it is instead of copying it to a register variable, which the compiler does itself.
	Arguments bool
	// Blocks writes a forward branch as an if with a block as well as with a goto.
	Blocks bool
	// AlsoC writes each draft a second time as C, for a compiler that builds C and C++ differently.
	AlsoC bool
	// NoBool is a compiler older than bool.
	NoBool bool
	// StackThis passes a method's object on the stack.
	StackThis bool
	// Frameless is the switch that builds functions without a frame, for a compiler that makes one by default.
	Frameless string
	// Intrinsics is the switch that has the compiler write string functions as string instructions, where it needs
	// telling.
	Intrinsics string
	// LineInfo is the switch that has the compiler write line numbers, which do not change the code; a search asks for
	// them to say which line of a source an instruction comes from. Empty for a compiler not known to take one.
	LineInfo string
	// Batches is a compiler that takes several spellings of a function in one source and one run, each in a namespace
	// of its own, which makes a search many times faster. A compiler without it is run once for each spelling.
	Batches bool
	// SwitchSets are the sets worth trying a near miss under: a function of a program need not be built with the sets its
	// neighbours were.
	SwitchSets []string
}

// generic holds what any C compiler takes.
var generic = Dialect{Name: "generic", Blocks: true}

var (
	borlandSets = []string{"-3 -ps -G", "-3 -ps", "-3 -ps -O2", "-3 -ps -G -O2", "-4 -ps -G", "-3 -ps -G -d"}
	mscSets     = []string{"/G3 /Ox", "/G3 /Od", "/G3 /Os /Oe", "/G3 /Ot /Oi /Oe", "/G3 /Ox /Gs"}
	msvcSets    = []string{"/O2", "/O1", "/O2 /Oy-", "/O1 /Oy-", "/Od"}

	borland = Dialect{Name: "borland", DeadJump: true, Arguments: true, Blocks: true, AlsoC: true, StackThis: true,
		Frameless: "-k-", LineInfo: "-y", SwitchSets: borlandSets}
	msc  = Dialect{Name: "msc", Blocks: true, NoBool: true, Intrinsics: "/Oi", SwitchSets: mscSets}
	msvc = Dialect{Name: "msvc", Blocks: true, LineInfo: "/Zd", Batches: true, SwitchSets: msvcSets}
)

// older is d for a version from before bool.
func older(d Dialect) Dialect {
	d.NoBool = true
	return d
}

// named are the dialects a catalog profile can name, by the names the catalog gives them.
var named = map[string]Dialect{
	family.DialectBorland:        borland,
	family.DialectBorlandPrebool: older(borland),
	family.DialectMSVC:           msvc,
	family.DialectMSVCPrebool:    older(msvc),
	family.DialectMSC:            msc,
	family.DialectGeneric:        generic,
}

// dialects are keyed by the start of a compiler id that the catalog does not hold, such as a version a project names
// before the catalog has it; the longest key that fits wins. They are the fallback of DialectFor: a profile of the
// catalog names its dialect itself. The keys are the ones the lookup had before the catalog named its dialects, so
// that an id of no row is spelled for as it always was; family.ForCompilerID would not do, for it knows only each
// family's default profile and none of these starts (bcc-5.6, cbuilder-2, turbo-c-1.0, quickc-2, borland-5.03,
// msvc-4.3).
var dialects = map[string]Dialect{
	"borland":   older(borland),
	"borland-5": borland,
	"bcc-5":     borland,
	"cbuilder":  borland,
	"turbo-c":   older(borland),
	"msc":       msc,
	"quickc":    msc,
	"msvc-2":    older(msvc),
	"msvc-4":    older(msvc),
	"msvc":      msvc,
}

// DialectFor is the dialect of the compiler profile id: the one the catalog names for the profile, or for an id that is
// not in the catalog the one the start of the id gives, and generic for any other.
func DialectFor(profile string) Dialect {
	if p, ok := family.Lookup(profile); ok {
		if d, ok := named[p.Dialect]; ok {
			return d
		}
	}
	best, at := generic, 0
	for key, d := range dialects {
		if strings.HasPrefix(profile, key) && len(key) > at {
			best, at = d, len(key)
		}
	}
	return best
}
