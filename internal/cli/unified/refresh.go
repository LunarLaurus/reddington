package unified

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"reddington/internal/platform"
	"reddington/internal/scaffold"
	"reddington/internal/settings"
)

// stampPath is the per-user record of the version that last refreshed each project. Tests replace it.
var stampPath = func() (string, error) {
	dir, err := platform.StateDir(platform.AppName)
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "refreshed.json"), nil
}

// root is the top of the repository the command is run in, or the current folder outside one.
func root() string {
	if out, err := exec.Command("git", "rev-parse", "--show-toplevel").Output(); err == nil { //nolint:gosec // G204: fixed arguments
		return strings.TrimSpace(string(out))
	}
	wd, _ := os.Getwd()
	return wd
}

// lookupEnv reads the environment. Tests replace it.
var lookupEnv = os.Getenv

// report prints what a refresh did, one file on each line.
func report(w io.Writer, res scaffold.Untouched, check bool) {
	verb := "refreshed"
	if check {
		verb = "would refresh"
	}
	for _, name := range res.Changed {
		_, _ = fmt.Fprintf(w, "reddington: %s %s\n", verb, name)
	}
	removed := "removed"
	if check {
		removed = "would remove"
	}
	for _, name := range res.Removed {
		_, _ = fmt.Fprintf(w, "reddington: %s %s (reddington's own commands do its work)\n", removed, name)
	}
	for _, name := range res.Kept {
		_, _ = fmt.Fprintf(w, "reddington: kept %s (changed or removed by a person)\n", name)
	}
	for _, name := range res.Held {
		_, _ = fmt.Fprintf(w, "reddington: kept %s (it works only with %s, which is kept)\n", name, res.HeldFor)
	}
	if res.NoRecord && len(res.Kept) > 0 {
		_, _ = fmt.Fprintf(w, "reddington: this project had no %s; \"reddington x86gate scaffold --refresh DIR\" "+
			"overwrites every template file, edited or not.\n", scaffold.WrittenFile)
	}
}

// runRefresh is "reddington refresh [--check] [DIR]". It exits 0, 1 with --check when a file would change, and 2
// on an error.
func runRefresh(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("reddington refresh", flag.ContinueOnError)
	flags.SetOutput(io.Discard)
	check := flags.Bool("check", false, "report only")
	if err := flags.Parse(args); err != nil || flags.NArg() > 1 {
		_, _ = fmt.Fprintln(stderr, "refresh: usage: reddington refresh [--check] [DIR]")
		return 2
	}
	dir := root()
	if flags.NArg() == 1 {
		dir = flags.Arg(0)
	}
	res, err := scaffold.RefreshUntouched(dir, *check)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "refresh:", err)
		return 2
	}
	report(stdout, res, *check)
	if len(res.Changed) == 0 && len(res.Removed) == 0 {
		_, _ = fmt.Fprintln(stdout, "reddington: nothing to refresh")
	} else if *check {
		return 1
	}
	return 0
}

// refreshAfterUpdate refreshes the scaffolded project the command runs in, the first time this version runs there. It
// writes its report to stderr and never stops the command. It does nothing in a source build, in CI, in a git hook or
// with REDDINGTON_SKIP_REFRESH set.
func refreshAfterUpdate(stderr io.Writer) {
	if version == "dev" {
		return
	}
	skip, _ := strconv.ParseBool(settings.FromEnv(lookupEnv, settings.ToolsSkipRefresh))
	if skip || lookupEnv("CI") != "" || lookupEnv("GIT_DIR") != "" || lookupEnv("GIT_INDEX_FILE") != "" {
		return
	}
	project, ok := projectDir()
	if !ok {
		return
	}
	stamp, err := stampPath()
	if err != nil {
		return
	}
	seen := map[string]string{}
	raw, err := os.ReadFile(stamp) //nolint:gosec // G304: the per-user stamp file
	if err == nil {
		_ = json.Unmarshal(raw, &seen)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return
	}
	if last, ok := seen[project]; ok && !newer(version, last) {
		return
	}
	res, err := scaffold.RefreshUntouched(project, false)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "reddington: the refresh after the update failed:", err)
		return // no stamp: the next run tries again
	}
	report(stderr, res, false)
	seen[project] = version
	data, err := json.MarshalIndent(seen, "", "  ")
	if err == nil {
		err = os.MkdirAll(filepath.Dir(stamp), 0o700)
	}
	if err == nil {
		err = os.WriteFile(stamp, data, 0o600)
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "reddington: cannot record the refresh:", err)
	}
}

// projectDir is the nearest folder at or above the current one that the scaffold wrote.
func projectDir() (string, bool) {
	dir, err := os.Getwd()
	if err != nil {
		return "", false
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(scaffold.RecordFile))); err == nil {
			return dir, true
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", false
		}
		dir = parent
	}
}

// newer says whether version a (1.2.3) is above b.
func newer(a, b string) bool {
	x, y := strings.Split(a, "."), strings.Split(b, ".")
	for i := 0; i < len(x) && i < len(y); i++ {
		n, _ := strconv.Atoi(x[i])
		m, _ := strconv.Atoi(y[i])
		if n != m {
			return n > m
		}
	}
	return len(x) > len(y)
}
