package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"unicode/utf8"

	"reddington/internal/contributor"
	"reddington/internal/mcp"
	"reddington/internal/platform"
	"reddington/internal/settings"
)

// runConnect is "reddington-mcp connect": it asks the server for a contributor identity and waits for the operator to approve
// it. The key is made here and kept in a mode 0600 key file (or, with --use-keyring, the OS keyring); only its public half is sent. It returns the process exit code.
func runConnect(ctx context.Context, args []string, out, errw io.Writer, keyring platform.Keyring) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(errw)
	set := settings.New(fs, settings.ProcessEnv)
	serverURL := set.String(settings.ServerURL)
	project := set.String(settings.ProjectName)
	label := set.String(settings.Label)
	every := set.Duration(settings.PollEvery)
	keyFile := set.String(settings.ContributorKeyFile)
	useKeyring := set.Bool(settings.UseKeyring)
	if err := set.Parse(args); err != nil {
		_, _ = fmt.Fprintln(errw, "connect:", err)
		return 2
	}
	base, err := url.Parse(strings.TrimRight(*serverURL, "/"))
	switch {
	case err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Host == "":
		_, _ = fmt.Fprintln(errw, "connect: --server must be http(s)://host")
		return 2
	case *project == "":
		_, _ = fmt.Fprintln(errw, "connect: --project is required")
		return 2
	case strings.TrimSpace(*label) == "" || utf8.RuneCountInString(*label) > 64:
		_, _ = fmt.Fprintln(errw, "connect: --label is required and at most 64 characters")
		return 2
	}
	connector := mcp.Connector{
		Store:     mcpStore(*keyFile, withOptIn(keyring, *useKeyring), *serverURL),
		Out:       out,
		PollEvery: *every,
	}
	if _, err := connector.Connect(ctx, *project, *label); err != nil {
		_, _ = fmt.Fprintln(errw, "connect:", err)
		return 1
	}
	return 0
}

// connectContext ends on an interrupt, so waiting for approval can be abandoned with Ctrl-C.
func connectContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt)
}

// withOptIn is the keyring a run may use: the given one, or the OS keyring only when the operator asked for it.
func withOptIn(keyring platform.Keyring, use bool) platform.Keyring {
	if keyring != nil {
		return keyring
	}
	if use {
		return platform.OSKeyring{}
	}
	return nil
}

// mcpStore is the contributor store of the bridge: the named key file, else the keyring when opted in, else the default file.
func mcpStore(keyFile string, keyring platform.Keyring, serverURL string) mcp.ContributorStore {
	st := contributor.NewStore(keyFile, keyring, serverURL)
	return mcp.ContributorStore{Keyring: st.Keyring, KeyFile: st.KeyFile, ServerURL: serverURL}
}
