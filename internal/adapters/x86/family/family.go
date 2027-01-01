// Package family holds what the compiler families of the x86 gate share: the check of a switch set against a family's allow
// list, and the reading of an address from a name such as fn_0043f799 or g_00494af4.
//
// Each family (Borland in package borland, Microsoft in package msvc) owns only what differs between compilers: where the
// compiler lives in its directory, its command line, the switches it allows, the object format it writes and how it decorates
// names. The comparison itself works on the format-neutral object model and lives in the gate.
package family

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// PreprocessToOutput turns a Microsoft compile command ("/c", switches, "/Fo<object>", source) into one that writes the
// preprocessed source to the standard output.
func PreprocessToOutput(args []string) []string {
	out := make([]string, 0, len(args)+1)
	for _, a := range args {
		if strings.HasPrefix(a, "/Fo") {
			continue
		}
		out = append(out, a)
		if a == "/c" {
			out = append(out, "/E")
		}
	}
	return out
}

// CheckSwitches refuses every switch that allowed does not match, so a switch that names a file, an include path, a macro, an
// assembler or a response file can never reach the compiler.
func CheckSwitches(allowed *regexp.Regexp, switches []string) error {
	for _, s := range switches {
		if !allowed.MatchString(s) {
			return fmt.Errorf("compiler switch %q is not on the allowed list for this compiler", s)
		}
	}
	return nil
}

// nameTokenRe finds fn_ and g_ followed by letters and digits; AddressFromName then checks that the token is a whole name part.
var nameTokenRe = regexp.MustCompile(`(?i)(?:fn|g)_([0-9a-z]*)`)

// AddressFromName reads the address a name spells. The name part must be fn_ or g_ followed by exactly eight hex digits and
// nothing else alphanumeric, and it must not continue a longer word on its left, so it matches inside compiler decoration
// such as "@fn_0043f799$qv" or "_g_00494af4" but not "xfn_0043f799" or "x__fn_0043f799". A name that spells two different
// addresses, or none, gives false.
func AddressFromName(name string) (uint32, bool) {
	if a, ok := memberAddress(name); ok {
		return a, true
	}
	var found uint32
	var count int
	for _, m := range nameTokenRe.FindAllStringSubmatchIndex(name, -1) {
		if joinedOnLeft(name, m[0]) {
			continue
		}
		digits := name[m[2]:m[3]]
		a, err := strconv.ParseUint(digits, 16, 32)
		if err != nil || len(digits) != 8 {
			return 0, false
		}
		if count > 0 && uint32(a) != found {
			return 0, false
		}
		found, count = uint32(a), count+1
	}
	return found, count > 0
}

// memberRe matches a Microsoft C++ name whose own identifier spells an address: ?fn_00401000@Class@@... The names after the
// first are scopes, so an address in them does not make the name ambiguous. A special name (??1, ??_G) starts with two
// question marks and is not matched.
var memberRe = regexp.MustCompile(`^\?(?:fn|g)_([0-9a-fA-F]{8})@`)

func memberAddress(name string) (uint32, bool) {
	m := memberRe.FindStringSubmatch(name)
	_, signature, found := strings.Cut(name, "@@")
	if m == nil || !found || nameTokenRe.MatchString(signature) {
		return 0, false
	}
	a, err := strconv.ParseUint(m[1], 16, 32)
	return uint32(a), err == nil
}

// joinedOnLeft reports whether the token starting at at continues a longer identifier: a letter or digit right before it, or
// underscores that themselves follow a letter or digit ("x__fn_..."). Underscores at the start of the name or after a
// decoration character ("_g_...", "@S@_g_...") are the compiler's prefix and do not join.
func joinedOnLeft(name string, at int) bool {
	i := at
	for i > 0 && name[i-1] == '_' {
		i--
	}
	return i > 0 && isAlnum(name[i-1])
}

func isAlnum(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z'
}
