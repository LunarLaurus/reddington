package worker

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"reddington/internal/config"
	"reddington/internal/contributor"
	"reddington/internal/platform"
	"reddington/internal/settings"
)

// exitPreflight is the status a start-up check exits with when the project needs a contributor key and there is none.
const exitPreflight = 64

// exitKeyed is the status it exits with when the project needs a contributor key and an approved one is in place: the start
// then needs neither the project's submission key nor a contributor name.
const exitKeyed = 10

// contributorStore picks where the identity lives: the key file when one is named (by flag or environment), else the OS
// keyring when one was opted in to, else the default key file.
func contributorStore(keyFile string, lookup func(string) string, keyring platform.Keyring, serverURL string) contributor.Store {
	if keyFile == "" && lookup != nil {
		keyFile = strings.TrimSpace(settings.FromEnv(lookup, settings.ContributorKeyFile))
	}
	return contributor.NewStore(keyFile, keyring, serverURL)
}

// withOptIn is the keyring a run may use: the injected one, or the OS keyring only when the operator asked for it. With
// neither it is nil, and a key file or a variable is the only source.
func withOptIn(keyring platform.Keyring, use bool) platform.Keyring {
	if keyring != nil {
		return keyring
	}
	if use {
		return platform.OSKeyring{}
	}
	return nil
}

// validLabel is printable ASCII, 1 to 64 characters, not all spaces: what the server accepts.
func validLabel(label string) bool {
	if len(label) < 1 || len(label) > 64 || strings.TrimSpace(label) == "" {
		return false
	}
	for i := 0; i < len(label); i++ {
		if label[i] < 0x20 || label[i] > 0x7e {
			return false
		}
	}
	return true
}

func validServer(raw string) bool {
	u, err := url.Parse(strings.TrimRight(raw, "/"))
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != ""
}

// runConnect is "reddington-worker connect": it asks the server for a contributor identity and waits for the operator's
// approval. The key stays in the key file (mode 0600) or, with --use-keyring, the OS keyring and only its public half is sent. What it prints is
// the code, the key fingerprint and the id, never the seed. It returns the process exit code.
func runConnect(ctx context.Context, args []string, out, errw io.Writer, keyring platform.Keyring, lookup func(string) string) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(errw)
	set := settings.New(fs, lookup)
	serverURL := set.String(settings.ServerURL)
	project := set.String(settings.ProjectName)
	label := set.String(settings.Label)
	keyFile := set.String(settings.ContributorKeyFile)
	useKeyring := set.Bool(settings.UseKeyring)
	tree := set.String(settings.Tree)
	every := set.Duration(settings.PollEvery)
	if err := set.Parse(args); err != nil {
		_, _ = fmt.Fprintln(errw, "connect:", err)
		return 2
	}
	switch {
	case !validServer(*serverURL):
		_, _ = fmt.Fprintln(errw, "connect: --server must be http(s)://host")
		return 2
	case *project == "":
		_, _ = fmt.Fprintln(errw, "connect: --project is required")
		return 2
	case !validLabel(*label):
		_, _ = fmt.Fprintln(errw, "connect: --label is required: printable ASCII, at most 64 characters")
		return 2
	}
	store := contributorStore(*keyFile, lookup, withOptIn(keyring, *useKeyring), *serverURL)
	if err := contributor.RefuseInside(store.KeyFile, *tree); err != nil {
		_, _ = fmt.Fprintln(errw, "connect:", err)
		return 1
	}
	connector := contributor.Connector{Store: store, Out: out, PollEvery: *every}
	if _, err := connector.Connect(ctx, *project, *label); err != nil {
		_, _ = fmt.Fprintln(errw, "connect:", err)
		return 1
	}
	return 0
}

// runPreflight is "reddington-worker preflight": a start-up check for a container. When the project requires contributor keys
// and no approved identity is stored it prints how to get one and returns 64; when one is in place it returns 10; when the
// project needs none, 0. A server that cannot be reached is a failure (1) the caller may choose to ignore.
func runPreflight(ctx context.Context, args []string, out, errw io.Writer, keyring platform.Keyring, lookup func(string) string, client *http.Client) int {
	fs := flag.NewFlagSet("preflight", flag.ContinueOnError)
	fs.SetOutput(errw)
	set := settings.New(fs, lookup)
	configPath := set.String(settings.ProjectConfig)
	serverURL := set.String(settings.ServerURL)
	projectID := set.String(settings.ProjectID)
	keyFile := set.String(settings.ContributorKeyFile)
	httpTimeout := set.Duration(settings.HTTPTimeout)
	allowHTTP := set.Bool(settings.AllowHTTP)
	useKeyring := set.Bool(settings.UseKeyring)
	if err := set.Parse(args); err != nil {
		_, _ = fmt.Fprintln(errw, "preflight:", err)
		return 2
	}
	if *configPath == "" {
		_, _ = fmt.Fprintln(errw, "preflight: --config is required")
		return 2
	}
	cfg, err := config.LoadWith(*configPath, config.Options{AllowHTTP: *allowHTTP})
	if err != nil {
		_, _ = fmt.Fprintln(errw, "preflight:", err)
		return 1
	}
	hash, err := config.ConfigHash(cfg)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "preflight:", err)
		return 1
	}
	server := strings.TrimRight(*serverURL, "/")
	if server == "" {
		server = strings.TrimRight(cfg.Server.URL, "/")
	}
	if server == "" {
		_, _ = fmt.Fprintln(errw, "preflight: no server URL: the project's config names none, "+
			"so pass --server or set REDDINGTON_SERVER")
		return 2
	}
	project := *projectID
	if project == "" {
		project = cfg.Project.ID
	}
	if client == nil {
		client = &http.Client{Timeout: *httpTimeout}
	}
	required, err := projectRequiresKeys(ctx, client, server, project, hash)
	if err != nil {
		_, _ = fmt.Fprintln(errw, "preflight:", err)
		return 1
	}
	if !required {
		return 0
	}
	store := contributorStore(*keyFile, lookup, withOptIn(keyring, *useKeyring), server)
	if _, _, err := store.Identity(project); err != nil {
		_, _ = fmt.Fprintf(errw, "preflight: project %q requires a connected contributor key and there is none: run reddington-worker connect "+
			"--server %s --project %s --label <name>, then ask the server's operator to run reddington-server approve <code>%s\n",
			project, server, project, keyProblem(err))
		return exitPreflight
	}
	_, _ = fmt.Fprintln(out, "preflight: the contributor key is in place")
	return exitKeyed
}

// keyProblem adds the reason when the key file itself is the trouble (readable by others, damaged), never its content.
func keyProblem(err error) string {
	if err == nil || errors.Is(err, contributor.ErrNoIdentity) {
		return ""
	}
	return " (" + err.Error() + ")"
}

func projectRequiresKeys(ctx context.Context, client *http.Client, serverURL, project, hash string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, serverURL+"/projects", nil)
	if err != nil {
		return false, err
	}
	resp, err := client.Do(req) //nolint:gosec // G704: the URL is the coordinator the operator configured
	if err != nil {
		return false, fmt.Errorf("read the project directory: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("read the project directory: status %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return false, err
	}
	return contributor.RequiredFrom(raw, project, hash)
}
