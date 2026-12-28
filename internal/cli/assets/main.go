// Package assets is the asset installer. As a command it installs the pinned assets of a manifest into one directory:
// it downloads each file, checks its size and SHA-256, stores it exactly as downloaded, and unpacks it by the
// manifest's rule. A fleet host runs it before the worker starts, to fetch a compiler from its private storage link.
//
//	reddington-assets install -manifest FILE -dest DIR [-only NAME]
//
// A manifest entry may name an environment variable in token_env; the token is read from it, sent only to the original
// https host, and never printed. See docs/ASSETS.md for the manifest fields.
package assets

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"

	"reddington/internal/assets"
	"reddington/internal/cliargs"
	"reddington/internal/settings"
)

// Program is the name the help uses; the one binary sets "reddington assets" here.
var Program = "reddington-assets"

const usageText = "usage: reddington-assets install -manifest FILE -dest DIR [-only NAME]"

// app holds what a test replaces: the HTTP client and the environment lookup.
type app struct {
	// Client downloads the assets. Nil means http.DefaultClient.
	Client *http.Client
	// Getenv reads the token a manifest names. Nil means os.Getenv.
	Getenv func(string) string
}

func (a *app) run(args []string, stdout, stderr io.Writer) int {
	return a.runContext(context.Background(), args, stdout, stderr)
}

// runContext returns the exit status: 0 done, 1 an install failed, 2 bad arguments.
func (a *app) runContext(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if cliargs.Handle(args, helpTable(), stdout) {
		return 0
	}
	if len(args) == 0 || args[0] != "install" {
		_, _ = fmt.Fprintln(stderr, usageText)
		return 2
	}
	fs := flag.NewFlagSet("reddington-assets install", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	set := settings.New(fs, settings.ProcessEnv)
	manifestPath := set.String(settings.AssetsManifest)
	dest := set.String(settings.AssetsDest)
	only := set.String(settings.AssetsOnly)
	retries := set.Int(settings.AssetsRetries)
	maxUnpacked := set.Int(settings.AssetsMaxUnpacked)
	if err := set.Parse(args[1:]); err != nil || *manifestPath == "" || *dest == "" || fs.NArg() != 0 {
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "reddington-assets: %v\n", err)
		}
		_, _ = fmt.Fprintln(stderr, usageText)
		return 2
	}
	if *only != "" && !plainName(*only) {
		_, _ = fmt.Fprintf(stderr, "reddington-assets: -only must be one plain asset name (no slash, backslash or ..), got %q\n", *only)
		return 2
	}
	data, err := os.ReadFile(*manifestPath) //nolint:gosec // G304: the manifest path is the operator's argument by design
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "reddington-assets: read the manifest: %v\n", err)
		return 1
	}
	manifest, err := assets.ParseManifest(data)
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "reddington-assets: %v\n", err)
		return 1
	}
	// Before anything is fetched: every download is plain https with no credentials in the URL, so a manifest cannot send the
	// host's token (or a request) anywhere in clear.
	for _, m := range manifest {
		if err := checkURL(m.URL); err != nil {
			_, _ = fmt.Fprintf(stderr, "reddington-assets: asset %s: %v\n", m.Name, err)
			return 1
		}
	}
	if *only != "" {
		kept := manifest[:0]
		for _, m := range manifest {
			if m.Name == *only {
				kept = append(kept, m)
			}
		}
		if len(kept) == 0 {
			_, _ = fmt.Fprintf(stderr, "reddington-assets: the manifest has no asset named %q\n", *only)
			return 1
		}
		manifest = kept
	}
	installer := assets.Installer{
		Fetcher: assets.HTTPFetcher{Client: a.Client}, Retries: *retries, Root: *dest, Getenv: a.Getenv,
		Limits: assets.UnpackLimits{MaxBytes: int64(*maxUnpacked)},
	}
	for _, m := range manifest {
		got, err := installer.Install(ctx, "", "", m)
		if err != nil {
			_, _ = fmt.Fprintf(stderr, "reddington-assets: asset %s: %v\n", m.Name, err)
			return 1
		}
		_, _ = fmt.Fprintf(stdout, "asset %s: ready (%d bytes)\n", got.Name, got.Size)
		if got.Unpacked != "" {
			_, _ = fmt.Fprintf(stdout, "asset %s: unpacked at %s\n", got.Name, got.Unpacked)
		}
	}
	return 0
}

// plainName reports whether s is one plain path component.
func plainName(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, `/\`)
}

// checkURL refuses a download URL that is not https, has no host, or carries credentials. The error never repeats the URL.
func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("the url cannot be parsed")
	}
	if u.Scheme != "https" || u.Host == "" {
		return fmt.Errorf("the url must be https with a host (got scheme %q)", u.Scheme)
	}
	if u.User != nil {
		return fmt.Errorf("the https url must not carry credentials; put a token in the environment and name it with token_env")
	}
	return nil
}

// Main installs a manifest's assets and returns the process exit code.
func Main(args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return (&app{}).runContext(ctx, args, stdout, stderr)
}
