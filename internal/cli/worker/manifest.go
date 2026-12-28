package worker

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"regexp"

	"reddington/internal/config"
	"reddington/internal/settings"
	"reddington/internal/worker"
)

// commitID is a full git commit id: 40 hex digits (SHA-1), or 64 (SHA-256).
var commitID = regexp.MustCompile(`^(?:[0-9a-f]{40}|[0-9a-f]{64})$`)

// listDigest is a SHA-256 digest as the manifest serves it.
var listDigest = regexp.MustCompile(`^[0-9a-f]{64}$`)

// runManifest is "reddington-worker manifest": it fetches the coordinator's signed manifest for the project the config
// describes, verifies it as a run does (with the config's [server] public_key when it declares one), and prints the run data,
// one "key value" line each: base_commit, then functions_sha256, open_sha256 and symbols_sha256 for the lists the coordinator
// serves a digest for. The worker container uses it to check out the base and to check the lists before each run (see
// docker/worker-x86/checkout.sh). Every value is checked to be hex before it is printed. It returns 0, 2 for a usage error
// and 1 for any other failure.
func runManifest(ctx context.Context, args []string, out, errw io.Writer, lookup func(string) string, client *http.Client) int {
	fs := flag.NewFlagSet("manifest", flag.ContinueOnError)
	fs.SetOutput(errw)
	set := settings.New(fs, lookup)
	configPath := set.String(settings.ProjectConfig)
	serverURL := set.String(settings.ServerURL)
	projectID := set.String(settings.ProjectID)
	httpTimeout := set.Duration(settings.HTTPTimeout)
	allowHTTP := set.Bool(settings.AllowHTTP)
	if err := set.Parse(args); err != nil {
		_, _ = fmt.Fprintln(errw, "manifest:", err)
		return 2
	}
	if fs.NArg() != 0 {
		_, _ = fmt.Fprintln(errw, "manifest: unexpected positional arguments")
		return 2
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(errw, "manifest: --config is required")
		return 2
	}
	cfg, err := config.LoadWith(*configPath, config.Options{AllowHTTP: *allowHTTP})
	if err != nil {
		_, _ = fmt.Fprintln(errw, "manifest:", err)
		return 1
	}
	if client == nil {
		client = &http.Client{Timeout: *httpTimeout}
	}
	run, err := worker.FetchRunData(ctx, client, cfg, *serverURL, *projectID, *allowHTTP)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "manifest:", err)
		return 1
	}
	if !commitID.MatchString(run.BaseCommit) {
		_, _ = fmt.Fprintf(errw, "manifest: the coordinator serves base_commit %q, which is not a full commit id\n", run.BaseCommit)
		return 1
	}
	lines := []struct{ key, value string }{
		{"functions_sha256", run.Functions}, {"open_sha256", run.Open}, {"symbols_sha256", run.Symbols},
	}
	for _, l := range lines {
		if l.value != "" && !listDigest.MatchString(l.value) {
			_, _ = fmt.Fprintf(errw, "manifest: the coordinator serves %s %q, which is not a SHA-256 digest\n", l.key, l.value)
			return 1
		}
	}
	_, _ = fmt.Fprintln(out, "base_commit "+run.BaseCommit)
	for _, l := range lines {
		if l.value != "" {
			_, _ = fmt.Fprintln(out, l.key+" "+l.value)
		}
	}
	return 0
}
