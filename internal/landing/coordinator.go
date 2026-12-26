package landing

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	"reddington/internal/config"
)

// ConfigFile is the project's config in its repository, relative to the working copy. The coordinator's key is pinned from it.
const ConfigFile = ".reddington/config.toml"

var (
	// ErrNoKeyPin: the project's config declares no [server] public_key, so the coordinator's answers cannot be trusted.
	ErrNoKeyPin = errors.New("landing: the project's config declares no [server] public_key, so the coordinator's key cannot be " +
		"pinned; a real landing refuses to run")
	// ErrNoLabels: the coordinator knows no pull request labels for the project.
	ErrNoLabels = errors.New("landing: the project's config declares no [landing] pr_labels, so a real landing has no labels to " +
		"put on the pull request")
)

// Coordinator is what a real landing asks the project's coordinator.
type Coordinator interface {
	// PRLabels returns the pull request labels the registration declares. The answer is trusted only when it is signed by
	// pin, the coordinator's public key as the project's own config declares it; any other signer is an error.
	PRLabels(ctx context.Context, pin ed25519.PublicKey) ([]string, error)
}

// readLabels pins the coordinator's key from the project's config in the working copy (the base branch, which Sync just made),
// asks the coordinator for the labels under that pin and checks them. Every failure is before anything is pushed.
func (l *lander) readLabels(ctx context.Context) ([]string, error) {
	// Only [server] public_key is used here, so a project whose [server] url is plain http on a private network (allowed for
	// LAN coordinators) is not refused for a field the landing never reads; the run talks to --server-url, not to that url.
	cfg, err := config.LoadWith(filepath.Join(l.d.Repo.Dir, filepath.FromSlash(ConfigFile)), config.Options{AllowHTTP: true})
	if err != nil {
		return nil, fmt.Errorf("landing: the project's config on the base branch: %w", err)
	}
	pin, err := keyPin(cfg.Server.PublicKey)
	if err != nil {
		return nil, err
	}
	labels, err := l.d.Coordinator.PRLabels(ctx, pin)
	if err != nil {
		return nil, err
	}
	if len(labels) == 0 {
		return nil, ErrNoLabels
	}
	for _, label := range labels {
		if strings.TrimSpace(label) == "" || strings.ContainsFunc(label, func(r rune) bool { return r < 0x20 || r == 0x7f }) {
			return nil, errors.New("landing: a label must be a name without control characters")
		}
	}
	return labels, nil
}

// keyPin decodes the config's [server] public_key: standard or unpadded base64 of a 32 byte Ed25519 key.
func keyPin(encoded string) (ed25519.PublicKey, error) {
	if strings.TrimSpace(encoded) == "" {
		return nil, ErrNoKeyPin
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(encoded)
	}
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, errors.New("landing: the project's config [server] public_key is not a base64 Ed25519 key")
	}
	return ed25519.PublicKey(raw), nil
}
