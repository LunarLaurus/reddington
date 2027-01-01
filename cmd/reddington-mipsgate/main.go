// Command reddington-mipsgate is the MIPS gate under its own name. The same code is "reddington mipsgate".
package main

import (
	"os"

	"reddington/internal/cli/mipsgate"
)

func main() {
	os.Exit(mipsgate.Main(os.Args[1:], os.Stdout, os.Stderr))
}
