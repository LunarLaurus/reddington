package cliargs

// describe.go is Reddington's addition to the copied help guard: the help of a command is written from the flags the
// command itself declares, so the two cannot differ.

import (
	"fmt"
	"io"

	"reddington/internal/settings"
)

// Command returns the help of one command: its usage line, what it does, and every flag it declares. run is the command
// itself, called only as far as its flags (see settings.Describe); it is nil for a command without flags.
func Command(usage, summary string, run func()) func(io.Writer) {
	return func(w io.Writer) {
		_, _ = fmt.Fprintf(w, "usage: %s\n\n%s\n", usage, summary)
		if run == nil {
			return
		}
		fs := settings.Describe(run)
		if fs == nil {
			return
		}
		_, _ = fmt.Fprint(w, "\nFlags (one dash or two):\n")
		fs.SetOutput(w)
		fs.PrintDefaults()
	}
}

// Normalize turns a leading "help" into the help flag, so "help" and "help <command>" ask for help. "help" anywhere
// else stays an ordinary argument or value.
func Normalize(args []string) []string {
	if len(args) == 0 || args[0] != "help" {
		return args
	}
	return append(append([]string{}, args[1:]...), "--help")
}

// Handle is HandleHelp after Normalize: the first thing a Reddington command does with its arguments.
func Handle(args []string, h HelpTable, w io.Writer) bool {
	return HandleHelp(Normalize(args), h, w)
}
