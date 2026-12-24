package mcp

import (
	"context"
	"crypto/ed25519"
	"io"
	"net/http"
	"time"

	"reddington/internal/contributor"
	"reddington/internal/platform"
)

// ContributorStore keeps one contributor identity per server and project in a key file or, when opted in, the OS keyring. It is the face of
// contributor.Store, which the worker shares.
type ContributorStore struct {
	Keyring platform.Keyring
	// KeyFile keeps the identity in this mode 0600 file instead of a keyring.
	KeyFile   string
	ServerURL string
}

func (s ContributorStore) inner() contributor.Store {
	return contributor.Store{Keyring: s.Keyring, KeyFile: s.KeyFile, ServerURL: s.ServerURL}
}

// Load returns the id and key of an approved identity for the project; ok is false when there is none.
func (s ContributorStore) Load(project string) (id string, key ed25519.PrivateKey, ok bool) {
	return s.inner().Load(project)
}

func (s ContributorStore) loadOrCreate(project string) (ed25519.PrivateKey, error) {
	return s.inner().LoadOrCreate(project)
}

func (s ContributorStore) saveID(project, id string) error { return s.inner().SaveID(project, id) }

// Connector runs the device-code connection for the bridge; see contributor.Connector.
type Connector struct {
	Store     ContributorStore
	Client    *http.Client
	Out       io.Writer
	PollEvery time.Duration
}

// Connect asks the server for a contributor identity for the project and returns the id the server assigned.
func (c Connector) Connect(ctx context.Context, project, label string) (string, error) {
	return contributor.Connector{Store: c.Store.inner(), Client: c.Client, Out: c.Out, PollEvery: c.PollEvery}.Connect(ctx, project, label)
}
