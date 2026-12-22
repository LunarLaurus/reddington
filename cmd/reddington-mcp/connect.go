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
	"time"
	"unicode/utf8"

	"reddington/internal/mcp"
	"reddington/internal/platform"
)

// runConnect is "reddington-mcp connect": it asks the server for a contributor identity and waits for the operator to approve
// it. The key is made here and kept in the OS keyring; only its public half is sent. It returns the process exit code.
func runConnect(ctx context.Context, args []string, out, errw io.Writer, keyring platform.Keyring) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(errw)
	serverURL := fs.String("server", "", "the Reddington server base URL")
	project := fs.String("project", "", "the project id to connect to")
	label := fs.String("label", "", "a short name the operator sees when approving (for example your machine)")
	every := fs.Duration("poll-every", 3*time.Second, "how often to ask whether the operator has approved")
	if err := fs.Parse(args); err != nil {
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
		Store:     mcp.ContributorStore{Keyring: keyring, ServerURL: *serverURL},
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
