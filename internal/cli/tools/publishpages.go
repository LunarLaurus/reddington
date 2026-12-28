package tools

import (
	"flag"
	"fmt"
	"io"
	"path/filepath"

	"reddington/internal/settings"
	"reddington/internal/tools/publishpages"
)

const publishPagesUsage = "usage: reddington-tools publish-pages [--site site] [--remote URL_OR_PATH] [--branch gh-pages] [--push]"

// runPublishPages publishes the static progress site to the gh-pages branch. The exit is 0 when it published or had nothing
// to publish, 3 for a refused file, a missing site folder or a git failure, and 2 for bad arguments.
func runPublishPages(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington-tools publish-pages", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	set := settings.New(flags, settings.ProcessEnv)
	site := set.String(settings.ToolsSite)
	repo := set.String(settings.ToolsPagesRepo)
	remote := set.String(settings.ToolsRemote)
	branch := set.String(settings.ToolsBranch)
	message := set.String(settings.ToolsMessage)
	push := set.Bool(settings.ToolsPush)
	if err := set.Parse(args); err != nil || flags.NArg() > 0 {
		_, _ = fmt.Fprintln(stderr, "publish-pages: bad arguments\n"+publishPagesUsage)
		return 2
	}
	top := root()
	if *site == "" {
		*site = filepath.Join(top, "site")
	}
	if *repo == "" {
		*repo = top
	}
	if *remote == "" {
		r, err := publishpages.DefaultRemote(*repo)
		if err != nil {
			_, _ = fmt.Fprintln(stderr, "publish-pages: "+err.Error())
			return 3
		}
		*remote = r
	}
	report, err := publishpages.Publish(publishpages.Options{Site: *site, Remote: *remote, Repo: *repo, Branch: *branch,
		Message: *message, Push: *push})
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "publish-pages: "+err.Error())
		return 3
	}
	_, _ = fmt.Fprintln(stdout, report)
	return 0
}
