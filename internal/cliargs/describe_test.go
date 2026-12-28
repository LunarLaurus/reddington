package cliargs

import (
	"io"
	"testing"
)

// TestHelpWordCountsOnlyFirst keeps "help" an ordinary value anywhere after the first argument, so
// "--function help" still acts.
func TestHelpWordCountsOnlyFirst(t *testing.T) {
	for _, args := range [][]string{{"--function", "help"}, {"regress", "help"}, {"-x", "help"}} {
		if Handle(args, HelpTable{}, io.Discard) {
			t.Errorf("%v was read as a help request", args)
		}
	}
	for _, args := range [][]string{{"help"}, {"help", "regress"}} {
		if !Handle(args, HelpTable{}, io.Discard) {
			t.Errorf("%v was not read as a help request", args)
		}
	}
}
