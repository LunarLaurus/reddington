// Package platform holds the single shared implementation of OS-dependent
// behaviour: user data/cache locations, credential storage and atomic writes.
// No command or script may branch on the OS itself.
package platform

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// AppName is the default application directory name.
const AppName = "reddington"

// DataDir returns <user config dir>/<app>, e.g. %AppData%\reddington on Windows,
// ~/Library/Application Support/reddington on macOS and $XDG_CONFIG_HOME/reddington
// on Linux.
func DataDir(app string) (string, error) {
	if app == "" {
		app = AppName
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("user config dir: %w", err)
	}
	return filepath.Join(base, app), nil
}

// CacheDir returns <user cache dir>/<app>.
func CacheDir(app string) (string, error) {
	if app == "" {
		app = AppName
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("user cache dir: %w", err)
	}
	return filepath.Join(base, app), nil
}

// AssetDir returns the versioned cache location for one downloaded asset.
// It rejects path escapes so a hostile config cannot write outside the cache.
func AssetDir(app, projectID, configHash, assetName string) (string, error) {
	for _, part := range []string{app, projectID, configHash, assetName} {
		if part == "" || part == "." || part == ".." || strings.ContainsAny(part, `/\`) {
			return "", fmt.Errorf("invalid asset path component %q", part)
		}
	}
	base, err := DataDir(app)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "assets", projectID, configHash, assetName), nil
}

// StateDir returns the location for leases, pinned fingerprints and the local ledger.
func StateDir(app string) (string, error) {
	base, err := DataDir(app)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "state"), nil
}

// LogsDir returns the location for client and server logs.
func LogsDir(app string) (string, error) {
	base, err := DataDir(app)
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "logs"), nil
}
