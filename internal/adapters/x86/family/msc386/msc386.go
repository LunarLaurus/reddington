// Package msc386 is the family of Microsoft's early 32-bit C compilers: cl386 with three passes, which writes 32-bit OMF.
// Its switches and objects are those the 16-bit family (msc16) reads; only the command line differs.
package msc386

import "reddington/internal/adapters/x86/family/msc16"

// Family is the early 32-bit Microsoft C family. The zero value is ready to use.
type Family struct{ msc16.Family }

// Name returns "msc386".
func (Family) Name() string { return "msc386" }

// AllowsBasedExterns reports false: only the 16-bit gate checks where a based extern lies.
func (Family) AllowsBasedExterns() bool { return false }

// Args builds the argument list. The compiler is a C compiler that hands any other extension to the linker without a word,
// so /Tc names the source as C whatever it is called. Paths are relative, as for the 16-bit family.
func (f Family) Args(dir, obj, src, sep string, flags, incs []string) []string {
	args := f.Family.Args(dir, obj, src, sep, flags, incs)
	args[len(args)-1] = "/Tc" + src
	return args
}
