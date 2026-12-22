// Command reddington-server runs the trusted local control plane. It is meant
// to be reached through an outbound-only Cloudflare Tunnel, never by opening
// an inbound port.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"reddington/internal/kit"
	"reddington/internal/server"
)

func main() {
	if len(os.Args) > 1 && adminCommands[os.Args[1]] {
		os.Exit(runAdmin(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	defaultPath, err := server.DefaultConfigPath()
	if err != nil {
		log.Fatalf("default config path: %v", err)
	}
	configPath := flag.String("config", defaultPath, "path to the server JSON config file")
	flag.Parse()

	cfg, err := server.LoadOrCreateConfig(*configPath)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	srv, err := newServer(*cfg)
	if err != nil {
		log.Fatalf("initialise server: %v", err)
	}

	stopAdmin, err := srv.ServeAdmin()
	if err != nil {
		log.Fatalf("admin listener: %v", err)
	}
	defer stopAdmin()

	httpServer := &http.Server{
		Addr:              cfg.ListenAddress,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
	}
	go func() {
		log.Printf("reddington-server listening on %s (config %s)", cfg.ListenAddress, *configPath)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	stopAdmin()
	if err := httpServer.Shutdown(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "shutdown:", err)
	}
}

// newServer builds the server and, for every project that names a config_path, serves that project's agent kit. The kit
// reads the project's config and the ledger, so a project's config file must hash to the config_hash it is registered with;
// anything else stops the start. A project with no config_path has no kit (its /agents.md answers 404).
func newServer(cfg server.Config) (*server.Server, error) {
	source := kit.NewSource(nil)
	srv, err := server.New(cfg, server.WithKit(source), server.WithFunctions(source))
	if err != nil {
		return nil, err
	}
	source.SetLedger(srv)
	source.LeaseTTL = srv.LeaseTTL() // a lease counts as a claim on a function for as long as the server honours it
	for _, project := range cfg.Projects {
		if project.ConfigPath == "" {
			continue
		}
		if err := source.Add(project.ProjectID, project.ConfigPath, project.ConfigHash); err != nil {
			return nil, fmt.Errorf("project %q: %w", project.ProjectID, err)
		}
	}
	return srv, nil
}
