// Copied from bulkhead, argv_safety.go (IsFlagShaped and IsHelpFlag only) at commit 61b9966c7cb2ad91d25843e7202f4caf1b6fa297.

package cliargs

// IsFlagShaped reports whether an argv element looks like a flag -
// any non-empty string starting with '-'. Used to reject misused
// flag-shaped args from becoming positional state-mutating input.
//
// Note: callers must decide policy on negative numbers ("-1") and
// stdin marker ("-"). Both return true here; the caller filters.
func IsFlagShaped(arg string) bool {
	return len(arg) > 0 && arg[0] == '-'
}

// IsHelpFlag matches the canonical help-flag spellings: --help, -h,
// -help, -H, --HELP, --Help. Case-insensitive on the long form so
// SHOUTING users get the same path as everyone else.
func IsHelpFlag(arg string) bool {
	switch arg {
	case "--help", "-h", "-help", "-H":
		return true
	}
	if len(arg) == 6 && (arg == "--HELP" || arg == "--Help") {
		return true
	}
	return false
}
