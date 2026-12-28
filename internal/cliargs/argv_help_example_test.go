// Copied from bulkhead, argv_help_example_test.go at commit 61b9966c7cb2ad91d25843e7202f4caf1b6fa297.

package cliargs

import (
	"fmt"
	"io"
	"os"
)

// Example shows the standard wiring in a fleet CLI's main: the help guard runs before anything
// else, so a help request can never reach a command that acts.
func Example() {
	args := []string{"merge", "owner/repo", "5", "--help"}
	help := HelpTable{
		Usage: func(w io.Writer) { _, _ = fmt.Fprintln(w, "tool <command> [args]") },
		Commands: map[string]func(io.Writer){
			"merge": func(w io.Writer) { _, _ = fmt.Fprintln(w, "tool merge <owner/repo> <number>") },
		},
	}
	if HandleHelp(args, help, os.Stdout) {
		return // help was printed; nothing else runs
	}
	fmt.Println("merging") // not reached for this input
	// Output:
	// tool merge <owner/repo> <number>
}

// ExampleHandleHelp: the first positional picks the help text.
func ExampleHandleHelp() {
	help := HelpTable{
		Usage:    func(w io.Writer) { _, _ = fmt.Fprintln(w, "global usage") },
		Commands: map[string]func(io.Writer){"triage": func(w io.Writer) { _, _ = fmt.Fprintln(w, "triage help") }},
	}
	HandleHelp([]string{"--json", "triage", "--help"}, help, os.Stdout)
	HandleHelp([]string{"approve", "-h"}, help, os.Stdout) // no approve help: global usage
	// Output:
	// triage help
	// global usage
}

// ExampleFlagValue reads --name value and --name=value.
func ExampleFlagValue() {
	v, ok, _ := FlagValue([]string{"--org", "example-org"}, "--org")
	fmt.Println(v, ok)
	v, ok, _ = FlagValue([]string{"--org=another-org"}, "--org")
	fmt.Println(v, ok)
	v, ok, _ = FlagValue([]string{"--json"}, "--org")
	fmt.Printf("%q %v\n", v, ok)
	// Output:
	// example-org true
	// another-org true
	// "" false
}

// ExamplePositionals drops flags and the values of the value flags.
func ExamplePositionals() {
	fmt.Println(Positionals([]string{"owner/repo", "--org", "a,b", "5", "--json"}, "--org"))
	// Output:
	// [owner/repo 5]
}

// ExampleCheckFlags rejects undeclared flags before any work starts.
func ExampleCheckFlags() {
	err := CheckFlags([]string{"owner/repo", "--bogus"}, []string{"--json"}, []string{"--org"})
	fmt.Println(err)
	// Output:
	// unknown flag "--bogus"
}
