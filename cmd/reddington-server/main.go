// Command reddington-server runs the trusted local control plane. It is meant
// to be reached through an outbound-only Cloudflare Tunnel, never by opening
// an inbound port.
package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"

	"reddington/internal/cliargs"
	"reddington/internal/kit"
	"reddington/internal/projectcheck"
	"reddington/internal/server"
	"reddington/internal/settings"
)

func main() {
	if cliargs.Handle(os.Args[1:], helpTable(), os.Stdout) {
		return
	}
	if len(os.Args) > 1 && adminCommands[os.Args[1]] {
		os.Exit(runAdmin(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
	}
	opts, err := resolveRun(os.Args[1:], settings.ProcessEnv, server.LoadOrCreateConfig)
	if err != nil {
		log.Fatalf("load config: %v", err)
	}
	cfg := opts.Config
	srv, err := newServer(*cfg, server.WithGit(server.GitOptions{}))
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
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
	}
	go func() {
		log.Printf("reddington-server listening on %s (config %s)", cfg.ListenAddress, opts.ConfigPath)
		if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("listen: %v", err)
		}
	}()

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, os.Interrupt, syscall.SIGTERM)
	<-stop
	ctx, cancel := context.WithTimeout(context.Background(), opts.ShutdownTimeout)
	defer cancel()
	stopAdmin()
	if err := httpServer.Shutdown(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "shutdown:", err)
	}
}

// newServer builds the server and, for every project that names a config_path, serves that project's agent kit. The kit
// reads the project's config and the ledger, so a project's config file must hash to the config_hash it is registered with;
// anything else stops the start. A project with no config_path has no kit (its /agents.md answers 404).
//
// With server.WithGit among extra (the server binary passes it) the coordinator keeps its own clone of each project's
// repository: the lists the kit serves are the ones at the project's base commit, read with git (the pins of the config are
// ignored; the coordinator hashes the lists itself), and the kit is given the new lists when the base moves. Without it the lists are read from
// the folder of config_path.
func newServer(cfg server.Config, extra ...server.Option) (*server.Server, error) {
	source := kit.NewSource(nil)
	source.AllowHTTP = cfg.AllowHTTP
	opts := append([]server.Option{server.WithKit(source), server.WithFunctions(source)}, extra...)
	srv, err := server.New(cfg, opts...)
	if err != nil {
		return nil, err
	}
	source.SetLedger(srv)
	source.LeaseTTL = srv.LeaseTTL() // a lease counts as a claim on a function for as long as the server honours it
	for _, project := range cfg.Projects {
		if project.ConfigPath == "" {
			continue
		}
		if lists, ok := srv.BaseLists(project.ProjectID, project.ConfigHash); ok {
			err = source.AddLists(project.ProjectID, project.ConfigPath, project.ConfigHash, lists)
		} else {
			err = source.Add(project.ProjectID, project.ConfigPath, project.ConfigHash)
		}
		if err != nil {
			return nil, fmt.Errorf("project %q: %w", project.ProjectID, err)
		}
	}
	srv.OnBaseChange(func(projectID, _ string, lists projectcheck.Lists) error { return source.SetLists(projectID, lists) })
	return srv, nil
}
