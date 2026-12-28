package unified

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"reddington/internal/cliargs"
	"reddington/internal/releasesign"
	"reddington/internal/selfgate"
	"reddington/internal/selfupdate"
)

// version is stamped by the release build (-X main.version=1.2.3). A build from source stays "dev", which never updates
// itself and never refreshes a project.
var version = "dev"

// releaseKeyText is the release public key of release/release-key.pub (a test keeps the two the same). An update is
// installed only when the release's file is signed by it.
const releaseKeyText = "lONXxW7IoE3fjgouPCSa/RR535n+Mm41RiOyt1hqwXE="

func versionText() string {
	if version == "dev" {
		return version
	}
	return "v" + version
}

// updateConfig is where the binary takes its updates from. Tests replace it.
var updateConfig = func() selfupdate.Config {
	return selfupdate.Config{
		GitHub: true, Owner: "LunarLaurus", Repo: "reddington",
		BinaryName: Name, CurrentVersion: versionText(), VersionedAssets: true,
	}
}

// runUpdate handles --update and --update-from. Any other argument is refused, so a typing mistake never updates.
func runUpdate(ctx context.Context, args []string, cfg selfupdate.Config, stdout, stderr io.Writer) int {
	err := cliargs.CheckFlags(args, []string{"--update", "--check"}, []string{"--update-from"})
	if extra := cliargs.Positionals(args, "--update-from"); err == nil && len(extra) > 0 {
		err = fmt.Errorf("unexpected argument %q", extra[0])
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "reddington:", err)
		return 2
	}
	if cfg.ReleaseKey == nil {
		if cfg.ReleaseKey, err = releasesign.ParsePublicKey(releaseKeyText); err != nil {
			_, _ = fmt.Fprintln(stderr, "reddington: the built-in release key:", err)
			return 1
		}
	}
	// The path is read before the update: afterwards the running file's name can be that of the .bak it was moved to.
	if exe, ok := runningFile(cfg.ExePath); ok {
		cfg.ExePath = exe
	}
	_, code := selfupdate.Handle(ctx, args, cfg, stdout, stderr)
	if code != 0 || slices.Contains(args, "--check") {
		return code
	}
	if !replaceCopies(cfg.ExePath, stdout, stderr) {
		code = 1
	}
	warnOtherGate(cfg.ExePath, stderr)
	return code
}

// runningFile is the file an update replaces: exe, or the running binary, with links followed.
func runningFile(exe string) (string, bool) {
	if exe == "" {
		var err error
		if exe, err = os.Executable(); err != nil {
			return "", false
		}
	}
	resolved, err := filepath.EvalSymlinks(exe)
	return resolved, err == nil
}

// names are the file names the binary is run under.
var names = []string{Name, Name + "-assets", Name + "-config-check", Name + "-mcp", Name + "-tools",
	Name + "-worker", Name + "-x86gate"}

// replaceCopies writes the binary at exe over each file beside it that has one of its names and other content: a copy
// or a hard link would otherwise stay the old release, the gate included. The file that was there is kept as
// <name>.bak. A symlink is left alone; one that does not lead to exe is named. It reports false when a file that
// should have been replaced was not.
func replaceCopies(exe string, stdout, stderr io.Writer) bool {
	own, err := os.ReadFile(exe) //nolint:gosec // G304: the running binary
	if err != nil {
		return true // nothing to copy from, so nothing was installed either
	}
	ok := true
	for _, name := range names {
		if strings.HasSuffix(strings.ToLower(exe), ".exe") {
			name += ".exe"
		}
		path := filepath.Join(filepath.Dir(exe), name)
		info, err := os.Lstat(path)
		if err != nil {
			continue
		}
		other, err := os.ReadFile(path) //nolint:gosec // G304: a fixed name beside the binary
		if err == nil && bytes.Equal(own, other) {
			continue
		}
		if !info.Mode().IsRegular() {
			_, _ = fmt.Fprintf(stderr, "reddington: %s is a link to another file and was not updated\n", path)
			continue
		}
		if err := replaceFile(path, own); err != nil {
			_, _ = fmt.Fprintf(stderr, "reddington: %s is still the old file, do not use it: %v\n", path, err)
			ok = false
			continue
		}
		_, _ = fmt.Fprintf(stdout, "reddington: updated %s too (the old file is %s.bak)\n", path, name)
	}
	return ok
}

// replaceFile moves path to path.bak and puts content in its place. A running program can be moved, so this works for
// one on Windows too. When the new file cannot be put there, the old one goes back.
func replaceFile(path string, content []byte) error {
	next := path + ".new"
	if err := os.WriteFile(next, content, 0o755); err != nil { //nolint:gosec // G306: an executable
		return err
	}
	defer func() { _ = os.Remove(next) }() // gone already after the rename
	if err := os.Remove(path + ".bak"); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if err := os.Rename(path, path+".bak"); err != nil {
		return err
	}
	if err := os.Rename(next, path); err != nil {
		return errors.Join(err, os.Rename(path+".bak", path))
	}
	return nil
}

// warnOtherGate says so when the reddington-x86gate that PATH finds is another file than the binary at exe: a person or
// an agent that types the name would run it, and it may be an older gate.
func warnOtherGate(exe string, stderr io.Writer) {
	found, err := exec.LookPath(selfgate.Name)
	if err != nil {
		return
	}
	own, errOwn := os.ReadFile(exe)       //nolint:gosec // G304: the running binary
	other, errOther := os.ReadFile(found) //nolint:gosec // G304: the file PATH names
	if errOwn == nil && errOther == nil && !bytes.Equal(own, other) {
		_, _ = fmt.Fprintf(stderr, "reddington: warning: %s on PATH is another file than %s and may be an older gate; "+
			"replace it with this binary, or use \"reddington x86gate\"\n", found, exe)
	}
}
