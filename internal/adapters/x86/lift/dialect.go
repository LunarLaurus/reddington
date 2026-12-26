package lift

import "strings"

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
}

// generic holds what any C compiler takes.
var generic = Dialect{Name: "generic", Blocks: true}

// dialects are keyed by the start of a compiler profile's id; the longest key that fits wins, so a profile can have its
// own entry beside its family's.
var dialects = map[string]Dialect{
	"borland": {Name: "borland", DeadJump: true, Arguments: true, Blocks: true},
	"msc":     {Name: "msc", Blocks: true},
	"msvc":    {Name: "msvc", Blocks: true},
}

// DialectFor is the dialect of the compiler profile id.
func DialectFor(profile string) Dialect {
	best, at := generic, 0
	for key, d := range dialects {
		if strings.HasPrefix(profile, key) && len(key) > at {
			best, at = d, len(key)
		}
	}
	return best
}
