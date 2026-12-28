// Copied from bulkhead, argv_help_test.go at commit 61b9966c7cb2ad91d25843e7202f4caf1b6fa297.

package cliargs

import (
	"bytes"
	"io"
	"reflect"
	"testing"
)

// --- help-first detection ---------------------------------------------------

func TestWantsHelp_AnywhereInArgs(t *testing.T) {
	cases := []struct {
		name string
		args []string
		want bool
	}{
		{"after the command", []string{"approve", "o/r", "5", "--help"}, true},
		{"short form", []string{"merge", "-h"}, true},
		{"before the command", []string{"--help", "triage"}, true},
		{"after a separator", []string{"foreach", "--", "tool", "--help"}, true},
		{"as a flag value", []string{"approve", "--body", "-h"}, true},
		{"absent", []string{"approve", "o/r", "5"}, false},
		{"long form spelling", []string{"approve", "--HELP"}, true},
		{"a bare question mark is not a help request", []string{"add", "?"}, false},
		{"empty", nil, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := WantsHelp(c.args); got != c.want {
				t.Fatalf("WantsHelp(%v) = %v, want %v", c.args, got, c.want)
			}
		})
	}
}

// A bare "?" is an ordinary argument: no help request, and it can be the command name. A fleet
// tool that wants "?" as help must map it itself.
func TestQuestionMarkIsPlainText(t *testing.T) {
	if WantsHelp([]string{"?"}) {
		t.Fatal("? must not be a help request")
	}
	if got := HelpTarget([]string{"?", "merge"}); got != "?" {
		t.Fatalf("HelpTarget(? merge) = %q, want ?", got)
	}
}

func TestHelpTarget_FirstPositional(t *testing.T) {
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"approve", "o/r", "--help"}, "approve"},
		{[]string{"--help", "triage"}, "triage"},
		{[]string{"?", "merge"}, "?"},
		{[]string{"--json", "merge", "--help"}, "merge"},
		{[]string{"--help"}, ""},
		{nil, ""},
	}
	for _, c := range cases {
		if got := HelpTarget(c.args); got != c.want {
			t.Errorf("HelpTarget(%v) = %q, want %q", c.args, got, c.want)
		}
	}
}

// --- HandleHelp: the action-free guard --------------------------------------

func testHelpTable() HelpTable {
	return HelpTable{
		Usage: func(w io.Writer) { _, _ = io.WriteString(w, "GLOBAL USAGE") },
		Commands: map[string]func(io.Writer){
			"merge": func(w io.Writer) { _, _ = io.WriteString(w, "MERGE HELP") },
		},
	}
}

func TestHandleHelp_RoutesToCommandHelp(t *testing.T) {
	var out bytes.Buffer
	if !HandleHelp([]string{"merge", "o/r", "5", "--help"}, testHelpTable(), &out) {
		t.Fatal("a help request must be handled, so the command cannot run")
	}
	if out.String() != "MERGE HELP" {
		t.Fatalf("want the command's own help, got %q", out.String())
	}
}

func TestHandleHelp_FallsBackToUsage(t *testing.T) {
	var out bytes.Buffer
	if !HandleHelp([]string{"approve", "o/r", "5", "--help"}, testHelpTable(), &out) {
		t.Fatal("an unhelped command must still be handled")
	}
	if out.String() != "GLOBAL USAGE" {
		t.Fatalf("want global usage, got %q", out.String())
	}
}

func TestHandleHelp_BareHelpIsUsage(t *testing.T) {
	var out bytes.Buffer
	HandleHelp([]string{"--help"}, testHelpTable(), &out)
	if out.String() != "GLOBAL USAGE" {
		t.Fatalf("bare --help should print usage, got %q", out.String())
	}
}

func TestHandleHelp_NoHelpIsNotHandled(t *testing.T) {
	var out bytes.Buffer
	if HandleHelp([]string{"merge", "o/r", "5"}, testHelpTable(), &out) {
		t.Fatal("a real command must not be swallowed by the help guard")
	}
	if out.Len() != 0 {
		t.Fatalf("no output expected, got %q", out.String())
	}
}

func TestHandleHelp_EmptyTableIsSafe(t *testing.T) {
	var out bytes.Buffer
	if !HandleHelp([]string{"x", "--help"}, HelpTable{}, &out) {
		t.Fatal("help with an empty table must still be handled")
	}
	if out.Len() != 0 {
		t.Fatalf("with no usage text nothing is printed, got %q", out.String())
	}
}

// --- flag helpers ------------------------------------------------------------

func TestFlagValue_SpaceAndEqualsForms(t *testing.T) {
	cases := []struct {
		name string
		args []string
		flag string
		want string
		ok   bool
	}{
		{"space form", []string{"--user", "bob"}, "--user", "bob", true},
		{"equals form", []string{"--user=bob"}, "--user", "bob", true},
		{"among other args", []string{"x", "--org", "a,b", "y"}, "--org", "a,b", true},
		{"absent", []string{"x"}, "--user", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok, err := FlagValue(c.args, c.flag)
			if err != nil || got != c.want || ok != c.ok {
				t.Fatalf("FlagValue(%v, %s) = (%q,%v,%v), want (%q,%v,nil)", c.args, c.flag, got, ok, err, c.want, c.ok)
			}
		})
	}
}

func TestFlagValue_MissingValueIsAnError(t *testing.T) {
	if _, _, err := FlagValue([]string{"--user"}, "--user"); err == nil {
		t.Fatal("--user with no value must be an error")
	}
}

func TestFlagValue_IgnoresFlagsAfterSeparator(t *testing.T) {
	if _, ok, _ := FlagValue([]string{"x", "--", "tool", "--org", "a"}, "--org"); ok {
		t.Fatal("--org after -- must not be read as our flag")
	}
}

func TestHasFlag(t *testing.T) {
	if !HasFlag([]string{"x", "--json"}, "--json") {
		t.Error("--json should be found")
	}
	if !HasFlag([]string{"--user=bob"}, "--user") {
		t.Error("--user= form should count as present")
	}
	if HasFlag([]string{"--jsonx"}, "--json") {
		t.Error("a longer flag must not match")
	}
	if HasFlag([]string{"x", "--", "tool", "--json"}, "--json") {
		t.Error("--json after -- must not be read as our flag")
	}
}

func TestPositionals_SkipsFlagsAndTheirValues(t *testing.T) {
	got := Positionals([]string{"o/r", "--org", "a,b", "5", "--json", "--user=bob"}, "--org", "--user")
	if want := []string{"o/r", "5"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Positionals = %v, want %v", got, want)
	}
}

func TestPositionals_AfterSeparatorEverythingIsPositional(t *testing.T) {
	got := Positionals([]string{"x", "--", "tool", "--json"}, "--org")
	if want := []string{"x", "tool", "--json"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Positionals = %v, want %v", got, want)
	}
}

func TestCheckFlags_RejectsUnknown(t *testing.T) {
	if err := CheckFlags([]string{"o/r", "--bogus"}, []string{"--json"}, []string{"--org"}); err == nil {
		t.Fatal("an unknown flag must be an error")
	}
}

func TestCheckFlags_AcceptsKnownAndValues(t *testing.T) {
	err := CheckFlags([]string{"o/r", "--json", "--org", "--weird-value", "--user=bob"}, []string{"--json"}, []string{"--org", "--user"})
	if err != nil {
		t.Fatalf("known flags and their values must pass: %v", err)
	}
}

func TestCheckFlags_HelpIsAlwaysAllowed(t *testing.T) {
	if err := CheckFlags([]string{"--help", "-h", "?"}, nil, nil); err != nil {
		t.Fatalf("help requests must never be rejected: %v", err)
	}
}

func TestCheckFlags_SeparatorPassesEverythingThrough(t *testing.T) {
	if err := CheckFlags([]string{"x", "--", "tool", "--anything"}, nil, nil); err != nil {
		t.Fatalf("after -- the tool owns its flags: %v", err)
	}
}

// --- edge cases -------------------------------------------------------------

func TestHandleHelp_NilCommandEntryFallsBackToUsage(t *testing.T) {
	var out bytes.Buffer
	h := HelpTable{
		Usage:    func(w io.Writer) { _, _ = io.WriteString(w, "GLOBAL USAGE") },
		Commands: map[string]func(io.Writer){"merge": nil},
	}
	if !HandleHelp([]string{"merge", "--help"}, h, &out) {
		t.Fatal("a nil command entry must still be handled")
	}
	if out.String() != "GLOBAL USAGE" {
		t.Fatalf("a nil entry should fall back to usage, got %q", out.String())
	}
}

func TestHandleHelp_WritesOnce(t *testing.T) {
	var out bytes.Buffer
	calls := 0
	h := HelpTable{Usage: func(w io.Writer) { calls++; _, _ = io.WriteString(w, "U") }}
	HandleHelp([]string{"--help"}, h, &out)
	if calls != 1 || out.String() != "U" {
		t.Fatalf("usage should be printed exactly once: calls=%d out=%q", calls, out.String())
	}
}

func TestHelpTarget_SkipsSingleDashArgs(t *testing.T) {
	if got := HelpTarget([]string{"-", "x"}); got != "x" {
		t.Fatalf("a lone - is flag-shaped, so the target is x; got %q", got)
	}
}

func TestWantsHelp_ExactSpellingsOnly(t *testing.T) {
	// --help=yes is not a help request; only the exact spellings are.
	if WantsHelp([]string{"--help=yes"}) {
		t.Fatal("--help=yes must not be read as a help request")
	}
}

func TestFlagValue_EmptyEqualsValue(t *testing.T) {
	got, ok, err := FlagValue([]string{"--org="}, "--org")
	if err != nil || !ok || got != "" {
		t.Fatalf("--org= should be present with an empty value: (%q,%v,%v)", got, ok, err)
	}
}

func TestPositionals_ValueFlagAtTheEndDoesNotPanic(t *testing.T) {
	got := Positionals([]string{"x", "--org"}, "--org")
	if want := []string{"x"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("Positionals = %v, want %v", got, want)
	}
}

func TestCheckFlags_ValueFlagWithoutValueIsAnError(t *testing.T) {
	if err := CheckFlags([]string{"--org"}, nil, []string{"--org"}); err == nil {
		t.Fatal("a value flag at the end with no value must be an error")
	}
}

func TestCheckFlags_ValueFlagEqualsFormNeedsNoNextArg(t *testing.T) {
	if err := CheckFlags([]string{"--org=a", "x"}, nil, []string{"--org"}); err != nil {
		t.Fatalf("--org=a takes its value inline: %v", err)
	}
}
