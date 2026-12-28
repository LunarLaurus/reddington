// Command reddington-worker is the contribution loop under its own name. The same code is "reddington worker".
package main

import (
	"os"

	"reddington/internal/cli/worker"
)

func main() {
	os.Exit(worker.Main(os.Args[1:], os.Stdout, os.Stderr))
}
