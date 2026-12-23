// Package gate decides whether one candidate source file reproduces one function of a target executable.
//
// It compiles the source with a pinned compiler into an object file, reads the object, finds the function's bytes,
// masks the bytes a fixup covers, and compares the rest with the target's bytes at the function's address over the whole
// declared size.
package gate
