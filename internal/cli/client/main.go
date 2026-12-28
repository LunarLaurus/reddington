// Package client is the contributor client. As a command it is the thin client: it resolves settings, installs
// hash-pinned assets and serves a local status page. No host Python, Docker
// or compiler is needed on the contributor's machine.
package client

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"time"

	"reddington/internal/assets"
	"reddington/internal/cliargs"
	"reddington/internal/platform"
	"reddington/internal/rom"
	rds "reddington/internal/settings"
)

// Program is the name the help uses; the one binary sets "reddington client" here.
var Program = "reddington"

type app struct {
	App             string
	RepoFetcher     repoFetcher
	ManifestFetcher manifestFetcher
	AssetFetcher    assets.Fetcher // test injection; production uses HTTPFetcher
	LocalConfig     *localConfig   // test injection; production reads from StateDir
}

func (a *app) name() string {
	if a.App != "" {
		return a.App
	}
	return platform.AppName
}

func (a *app) fetchRepoConfig(ctx context.Context, ref string) ([]byte, error) {
	if a.RepoFetcher != nil {
		return a.RepoFetcher.FetchConfig(ctx, ref)
	}
	return HTTPRepoFetcher{}.FetchConfig(ctx, ref)
}

func (a *app) Run(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if cliargs.Handle(args, helpTable(), stdout) {
		return nil
	}
	opts, err := parseOptions(args, stderr)
	if err != nil {
		return err
	}
	name := a.name()

	localPath := opts.ConfigPath
	if localPath == "" {
		stateDir, err := platform.StateDir(name)
		if err != nil {
			return err
		}
		localPath = filepath.Join(stateDir, "local.json")
	}
	var local localConfig
	if a.LocalConfig != nil {
		local = *a.LocalConfig
	} else {
		local, err = loadLocalConfig(localPath)
		if err != nil {
			return err
		}
	}

	if opts.Tidy {
		preview := !opts.ConfirmTidy
		report, err := assets.Tidy(name, preview, nil)
		if err != nil {
			return err
		}
		if preview {
			_, _ = fmt.Fprintf(stdout, "Tidy-up preview: %d bytes in %d file(s) would be reclaimed.\n", report.ReclaimedBytes, len(report.Removed))
			for _, removed := range report.Removed {
				_, _ = fmt.Fprintf(stdout, "  %s\n", removed)
			}
			_, _ = fmt.Fprintln(stdout, "State, logs and identity are preserved. Re-run with --confirm-tidy to apply.")
			return nil
		}
		_, _ = fmt.Fprintf(stdout, "Tidy-up complete: reclaimed %d bytes from %d file(s).\n", report.ReclaimedBytes, len(report.Removed))
		return nil
	}

	r := &resolver{
		Opts: opts, Env: rds.ProcessEnv, Local: local,
		FetchRepoConfig: a.fetchRepoConfig, App: name,
	}
	s, err := r.Resolve(ctx)
	if err != nil {
		return err
	}
	if err := checkTrust(s, opts.TrustFP); err != nil {
		return err
	}
	if s.Pinned[s.Server] != s.Fingerprint {
		if err := persistTrust(s); err != nil {
			return fmt.Errorf("pin server fingerprint: %w", err)
		}
	}

	var manifest []assets.AssetManifest
	var source assets.Fetcher
	if s.AssetManifest != "" {
		data, err := os.ReadFile(s.AssetManifest)
		if err != nil {
			return fmt.Errorf("read local asset manifest: %w", err)
		}
		manifest, err = assets.ParseManifest(data)
		if err != nil {
			return err
		}
		source = assets.FileFetcher{Root: s.AssetRoot}
	} else {
		fetcher := a.ManifestFetcher
		if fetcher == nil {
			fetcher = HTTPManifestFetcher{AllowHTTP: opts.AllowHTTP}
		}
		if s.Server == "" {
			return fmt.Errorf("no server URL: the project's config names none, so pass --server or set REDDINGTON_SERVER")
		}
		env, err := fetcher.FetchManifest(ctx, s.Server, s.ProjectID, s.ConfigHash)
		if err != nil {
			return fmt.Errorf("fetch manifest: %w", err)
		}
		view, err := verifyManifest(env, s.ProjectID, s.ConfigHash, s.ServerPublicKey)
		if err != nil {
			return err
		}
		data, err := a.fetchRepoConfig(ctx, view.AssetManifestURL)
		if err != nil {
			return fmt.Errorf("fetch asset manifest: %w", err)
		}
		manifest, err = assets.ParseManifest(data)
		if err != nil {
			return err
		}
		source = a.AssetFetcher
		if source == nil {
			source = assets.HTTPFetcher{}
		}
	}

	installer := assets.Installer{App: name, Fetcher: source, Retries: 2}
	for _, m := range manifest {
		got, err := installer.Install(ctx, s.ProjectID, s.ConfigHash, m)
		if err != nil {
			return fmt.Errorf("asset %s: %w", m.Name, err)
		}
		_, _ = fmt.Fprintf(stdout, "asset %s: ready (%d bytes)\n", got.Name, got.Size)
		if got.Unpacked != "" {
			_, _ = fmt.Fprintf(stdout, "asset %s: unpacked\n", got.Name)
		}
	}
	if s.ROMName != "" && len(s.ROMHashes) > 0 {
		romPath := firstNonEmpty(opts.ROM, local.ROMPath)
		if romPath == "" {
			_, _ = fmt.Fprintf(stdout, "target %s not supplied: pass --target <path> to your own copy; Reddington never bundles or copies it.\n", s.ROMName)
		} else {
			verified, err := rom.Verify(romPath, rom.Declaration{Name: s.ROMName, Hashes: s.ROMHashes})
			if err != nil {
				return fmt.Errorf("verify target %s: %w", s.ROMName, err)
			}
			recordPath := filepath.Join(filepath.Dir(localPath), "rom.json")
			if err := rom.Save(recordPath, verified); err != nil {
				return err
			}
			if a.LocalConfig == nil {
				local.ROMPath = verified.Path
				local.ROM = verified
				if err := saveLocalConfig(localPath, local); err != nil {
					return err
				}
			}
			_, _ = fmt.Fprintf(stdout, "target %s: verified locally (%d bytes, sha256 %s)\n", verified.Name, verified.Size, verified.SHA256)
		}
	}
	if opts.Once {
		_, _ = fmt.Fprintln(stdout, "one-shot setup complete; status page not started")
		return nil
	}

	installed, err := assets.List(name, s.ProjectID, s.ConfigHash)
	if err != nil {
		return err
	}
	page := &statusPage{
		App: name, Project: s.ProjectID, Server: displayURL(s.Server), Assets: installed,
		Tidy: func(dryRun bool) (assets.TidyReport, error) {
			return assets.Tidy(name, dryRun, nil)
		},
	}
	handler := page.Handler()
	listener, err := listenStatus(opts.StatusPort, handler)
	if err != nil {
		return fmt.Errorf("status page: %w", err)
	}
	server := newStatusServerTimeout(handler, opts.StatusHeaderTimeout)
	go func() { _ = server.Serve(listener) }()
	_, _ = fmt.Fprintf(stdout, "status page: http://127.0.0.1:%d/\n", opts.StatusPort)
	<-ctx.Done()
	return server.Shutdown(context.Background())
}

// statusReadHeaderTimeout bounds how long a client may take to send its request
// headers to the local status page.
const statusReadHeaderTimeout = 10 * time.Second

// newStatusServer builds the HTTP server for the local status page with the default header timeout.
func newStatusServer(handler http.Handler) *http.Server {
	return newStatusServerTimeout(handler, statusReadHeaderTimeout)
}

// newStatusServerTimeout builds the status page server; a timeout of zero or less takes the default.
func newStatusServerTimeout(handler http.Handler, readHeaderTimeout time.Duration) *http.Server {
	if readHeaderTimeout <= 0 {
		readHeaderTimeout = statusReadHeaderTimeout
	}
	return &http.Server{Handler: handler, ReadHeaderTimeout: readHeaderTimeout}
}

// Main runs the client and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	a := &app{}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := a.Run(ctx, args, stdout, stderr); err != nil {
		_, _ = fmt.Fprintln(stderr, "reddington:", err)
		return 1
	}
	return 0
}
