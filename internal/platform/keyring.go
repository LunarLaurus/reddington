package platform

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// ErrNotFound is what Get wraps when the store has no such entry, as opposed to a store that could not be read (locked,
// unreachable, denied). Callers that would create an entry on "missing" must not do so for any other failure.
var ErrNotFound = errors.New("keyring: no such entry")

// Keyring is the credential store abstraction. Only the real implementation
// touches the OS; tests use FakeKeyring.
type Keyring interface {
	Get(service, user string) (string, error)
	Set(service, user, secret string) error
	Delete(service, user string) error
}

// OSKeyring uses Windows Credential Manager, macOS Keychain or the Linux
// Secret Service through one dependency, so callers never branch on the OS.
type OSKeyring struct{}

func (OSKeyring) Get(service, user string) (string, error) {
	secret, err := keyring.Get(service, user)
	if err != nil {
		if errors.Is(err, keyring.ErrNotFound) {
			return "", fmt.Errorf("keyring get: %w", ErrNotFound)
		}
		return "", fmt.Errorf("keyring get: %w", err)
	}
	return secret, nil
}

func (OSKeyring) Set(service, user, secret string) error {
	if err := keyring.Set(service, user, secret); err != nil {
		return fmt.Errorf("keyring set: %w", err)
	}
	return nil
}

func (OSKeyring) Delete(service, user string) error {
	if err := keyring.Delete(service, user); err != nil {
		return fmt.Errorf("keyring delete: %w", err)
	}
	return nil
}

// FakeKeyring is an in-memory implementation for tests.
type FakeKeyring struct {
	values map[string]string
}

func NewFakeKeyring() *FakeKeyring {
	return &FakeKeyring{values: make(map[string]string)}
}

func (f *FakeKeyring) key(service, user string) string { return service + "\x00" + user }

func (f *FakeKeyring) Get(service, user string) (string, error) {
	v, ok := f.values[f.key(service, user)]
	if !ok {
		return "", fmt.Errorf("secret not found: %w", ErrNotFound)
	}
	return v, nil
}

func (f *FakeKeyring) Set(service, user, secret string) error {
	f.values[f.key(service, user)] = secret
	return nil
}

func (f *FakeKeyring) Delete(service, user string) error {
	delete(f.values, f.key(service, user))
	return nil
}
