// Command reddington-x86gate is the x86 gate and its tools under its own name. The same code is "reddington x86gate".
package main

import (
	"os"

	"reddington/internal/cli/x86gate"
)

func main() {
	os.Exit(x86gate.Main(os.Args[1:], os.Stdout, os.Stderr))
}
