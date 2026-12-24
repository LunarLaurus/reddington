package main

import (
	"flag"
	"fmt"
	"io"
	"os"

	"reddington/internal/settings"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run writes the tunnel config and returns the exit status: 0 done, 1 the write failed, 2 bad arguments.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("deploy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	set := settings.New(fs, settings.ProcessEnv)
	configPath := set.String(settings.DeployWriteConfig)
	hostname := set.String(settings.DeployHostname)
	service := set.String(settings.DeployService)
	if err := set.Parse(args); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if *hostname == "" {
		_, _ = fmt.Fprintln(stderr, "deploy: --hostname (or REDDINGTON_TUNNEL_HOSTNAME) is required: the public hostname of your coordinator")
		return 2
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(stderr, "usage: deploy --write-config PATH --hostname H [--service S]")
		return 2
	}
	if err := WriteTunnelConfig(*configPath, *hostname, *service); err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 1
	}
	_, _ = fmt.Fprintf(stdout, "wrote %s\n", *configPath)
	return 0
}
