package foreign

// What a decompiler's own export needs, where no project of another release stands behind the names: the address is in
// the name, and each function's head is all that is known of how it is called.

import (
	"regexp"
	"strconv"
)

// addressNamed matches a name that a decompiler, or a project after it, made of an address.
var addressNamed = regexp.MustCompile(`^(?:FUN_|fn_|func_0x|g_|DAT_|[a-z]{1,3}Ram)([0-9a-fA-F]{8})$`)

// fileNamed matches the name ExportDecompiled.java gives a function's file, without the ".c".
var fileNamed = regexp.MustCompile(`^[0-9a-fA-F]{8}$`)

// callee matches the name of a function that has no name but its address.
var callee = regexp.MustCompile(`^(?:FUN_|fn_|func_0x)([0-9a-fA-F]{8})$`)

func hexAddress(s string) (uint32, bool) {
	a, err := strconv.ParseUint(s, 16, 32)
	return uint32(a), err == nil
}

// OwnAddress reads the address out of a name made of one.
func OwnAddress(name string) (uint32, bool) {
	m := addressNamed.FindStringSubmatch(name)
	if m == nil {
		return 0, false
	}
	return hexAddress(m[1])
}

// FileAddress reads the address out of the base name of an exported file.
func FileAddress(base string) (uint32, bool) {
	if !fileNamed.MatchString(base) {
		return 0, false
	}
	return hexAddress(base)
}

// Declare takes the head of an exported function as its declaration, where the header has none.
func (h *Header) Declare(f *File) {
	if h.protos[f.Name] == nil {
		h.protos[f.Name] = h.prototype(f.ret, f.args)
	}
}
