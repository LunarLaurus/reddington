// Command reddington-config-check is the check of a project's files under its own name. The same code is "reddington config-check".
package main

import (
	"os"

	"reddington/internal/cli/configcheck"
)

func main() {
	os.Exit(configcheck.Main(os.Args[1:], os.Stdout, os.Stderr))
}
