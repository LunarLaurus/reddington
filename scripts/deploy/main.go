package main

import (
	"flag"
	"fmt"
	"os"
)

func main() {
	configPath := flag.String("write-config", "", "path to write the tunnel config")
	hostname := flag.String("hostname", "coordinator.example.org", "tunnel hostname")
	service := flag.String("service", "reddington-server:7071", "upstream service")
	flag.Parse()

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "usage: deploy --write-config PATH [--hostname H] [--service S]")
		os.Exit(2)
	}
	if err := WriteTunnelConfig(*configPath, *hostname, *service); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("wrote %s\n", *configPath)
}
