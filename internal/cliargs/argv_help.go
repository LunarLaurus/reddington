// Copied from bulkhead, argv_help.go at commit 61b9966c7cb2ad91d25843e7202f4caf1b6fa297.

package cliargs

// argv_help.go is the help-first argument guard shared by fleet CLIs.
//
// The rule: a help request never acts. If a help request (see IsHelpFlag: --help, -h and their
// long-form variants) appears anywhere in the arguments, help is printed and the command does not run,
// whatever else the arguments say. The first positional argument picks which help text to show.
// Commands without their own help fall back to the program's global usage.
//
// Call HandleHelp before any command runs or any client is built. The helpers take no client and
// perform no I/O beyond the writer they are given.

import (
	"fmt"
	"io"
	"strings"
)

// HelpTable is a program's help text: the global usage, and optional per-command help.
type HelpTable struct {
	// Usage prints the global usage. It may be nil, in which case nothing is printed.
	Usage func(io.Writer)
	// Commands maps a command name to its own help text.
	Commands map[string]func(io.Writer)
}

// WantsHelp reports whether a help request appears anywhere in args. It is positional-agnostic on
// purpose: a value that happens to be "-h" also counts. That is safe, because help never acts.
func WantsHelp(args []string) bool {
	for _, a := range args {
		if IsHelpFlag(a) {
			return true
		}
	}
	return false
}

// HelpTarget returns the first positional argument, which names the command help is for. Flags
// and help requests before it are skipped. It returns "" when there is none.
func HelpTarget(args []string) string {
	for _, a := range args {
		if IsHelpFlag(a) || IsFlagShaped(a) {
			continue
		}
		return a
	}
	return ""
}

// HandleHelp prints help and reports true when args ask for it. When it returns true the caller
// returns without acting. Help is chosen by the first positional argument: that command's help
// when it has one, otherwise the global usage.
func HandleHelp(args []string, h HelpTable, w io.Writer) bool {
	if !WantsHelp(args) {
		return false
	}
	if fn, ok := h.Commands[HelpTarget(args)]; ok && fn != nil {
		fn(w)
		return true
	}
	if h.Usage != nil {
		h.Usage(w)
	}
	return true
}

// FlagValue returns the value of a flag given as "--name value" or "--name=value". ok is false
// when the flag is absent. It is an error when the flag is present with no value. Flags after "--"
// belong to the wrapped tool and are not read.
func FlagValue(args []string, name string) (value string, ok bool, err error) {
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			break
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"="), true, nil
		}
		if a == name {
			rest := args[i+1:]
			if len(rest) == 0 {
				return "", true, fmt.Errorf("%s needs a value", name)
			}
			return rest[0], true, nil
		}
	}
	return "", false, nil
}

// HasFlag reports whether a flag appears in args before any "--", in either the bare or the
// "--name=value" form.
func HasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

// Positionals returns the arguments that are not flags, and not the values of the listed value
// flags. After "--" every argument is positional.
func Positionals(args []string, valueFlags ...string) []string {
	takesValue := map[string]bool{}
	for _, f := range valueFlags {
		takesValue[f] = true
	}
	var out []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			out = append(out, args[i+1:]...)
			break
		}
		if IsFlagShaped(a) {
			if takesValue[a] && i+1 < len(args) {
				i++
			}
			continue
		}
		out = append(out, a)
	}
	return out
}

// CheckFlags returns an error for any flag that is not declared, and for a value flag with no value
// (at the end of args, or followed by "--"). Boolean flags take no value; value flags take the
// next argument or use the = form. Help requests are always allowed, and
// everything after "--" belongs to the tool being run, so it is not checked.
func CheckFlags(args []string, boolFlags, valueFlags []string) error {
	known := map[string]bool{}
	for _, f := range boolFlags {
		known[f] = true
	}
	takesValue := map[string]bool{}
	for _, f := range valueFlags {
		known[f] = true
		takesValue[f] = true
	}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			return nil
		}
		if IsHelpFlag(a) || !IsFlagShaped(a) {
			continue
		}
		name, _, hasEq := strings.Cut(a, "=")
		if !known[name] {
			return fmt.Errorf("unknown flag %q", name)
		}
		if takesValue[name] && !hasEq {
			rest := args[i+1:]
			if len(rest) == 0 || rest[0] == "--" {
				return fmt.Errorf("%s needs a value", name)
			}
			i++
		}
	}
	return nil
}
