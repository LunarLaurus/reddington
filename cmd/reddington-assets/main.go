// Command reddington-assets is the asset installer under its own name. The same code is "reddington assets".
package main

import (
	"os"

	"reddington/internal/cli/assets"
)

func main() {
	os.Exit(assets.Main(os.Args[1:], os.Stdout, os.Stderr))
}
