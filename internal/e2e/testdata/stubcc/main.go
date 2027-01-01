// Command stubcc stands in for a Borland compiler in end-to-end tests. It reads the source named last on its command
// line and writes an OMF object to the -o path: the object for a function that reproduces the target when the source
// declares "int b" before "int a", and the object of a different function otherwise. With a switch set in the file named by
// STUBCC_MATCH_FLAGS it matches only when that switch is on the command line. No compiler or game data is involved.
package main

import (
	"fmt"
	"os"
	"strings"

	"reddington/internal/adapters/x86/x86fixture"
)

func main() {
	args := os.Args[1:]
	// Installed as CPP32.EXE too: the preprocessing run that goes with every compile.
	if out, done := x86fixture.Preprocess("", os.Args[0], args); done {
		_, _ = os.Stdout.Write(out)
		return
	}
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "stubcc: no arguments")
		os.Exit(1)
	}
	source, err := os.ReadFile(args[len(args)-1])
	if err != nil {
		fmt.Fprintln(os.Stderr, "stubcc: "+err.Error())
		os.Exit(1)
	}
	var objPath string
	hasSwitch := map[string]bool{}
	for _, a := range args {
		if p, ok := strings.CutPrefix(a, "-o"); ok {
			objPath = p
		}
		hasSwitch[a] = true
	}
	matching := true
	if want := os.Getenv("STUBCC_MATCH_SWITCH"); want != "" {
		matching = hasSwitch[want]
	} else {
		text := string(source)
		b, a := strings.Index(text, "int b = 2;"), strings.Index(text, "int a = 1;")
		matching = b >= 0 && a >= 0 && b < a
	}
	code := []byte{0x55, 0x8b, 0xec, 0xe8, 0, 0, 0, 0, 0x5d, 0xc3} // a different function: 10 bytes
	funcs := []x86fixture.Func{{Name: "@fn_00401000$qv", Code: code}}
	if matching { // the original: a 6-byte wrapper that calls fn_0043f799
		funcs[0].Code = []byte{0xe8, 0, 0, 0, 0, 0xc3}
		funcs[0].Refs = []x86fixture.Ref{{Offset: 1, Symbol: "@fn_0043f799$qv", Rel: true}}
	}
	if err := os.WriteFile(objPath, x86fixture.OMF(funcs), 0o600); err != nil {
		fmt.Fprintln(os.Stderr, "stubcc: "+err.Error())
		os.Exit(1)
	}
}
