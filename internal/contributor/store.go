// Package contributor holds what a client needs to act as a connected contributor: the key and the server-assigned id (kept
// in the OS keyring or in a private key file), the device-code connection that obtains them, and the signature on a request.
// The reddington-mcp bridge and reddington-worker share it.
package contributor

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"reddington/internal/platform"
)

// keyringService is the OS keyring service the contributor identities live under.
const keyringService = "reddington"

// ErrKeyFileTooOpen means the key file can be read by other users: a group or other permission bit on Linux and macOS, a
// DACL that is not owner-only on Windows. The wrapped error names the command that fixes it.
var ErrKeyFileTooOpen = errors.New("contributor: the key file is readable by other users")

// ErrNoIdentity means no approved identity is stored for the project.
var ErrNoIdentity = errors.New("contributor: no approved identity for this server and project")

// Store keeps one contributor identity per server and project: the Ed25519 seed and, once the operator has approved the
// connection, the id the server assigned. With KeyFile set the identity lives in that file (JSON, for one server and
// project, owner-only: mode 0600, or on Windows a protected DACL for the current user alone; see
// platform.WriteFileAtomicOwnerOnly); otherwise in the OS keyring. The seed is never printed, logged or put in an error.
type Store struct {
	Keyring   platform.Keyring
	KeyFile   string
	ServerURL string
}

type entry struct {
	Server  string `json:"server,omitempty"`
	Project string `json:"project,omitempty"`
	Seed    string `json:"seed"`
	ID      string `json:"id,omitempty"`
}

func normalServer(u string) string { return strings.TrimRight(strings.ToLower(u), "/") }

func (s Store) user(project string) string {
	return "contributor:" + normalServer(s.ServerURL) + "#" + project
}

// read returns the stored entry; found is false when there is none. A damaged or foreign file is an error, never a partial
// answer, and the error does not repeat the file's content.
func (s Store) read(project string) (e entry, found bool, err error) {
	if project == "" {
		return entry{}, false, nil
	}
	if s.KeyFile != "" {
		return s.readFile(project)
	}
	if s.Keyring == nil {
		return entry{}, false, nil
	}
	secret, gerr := s.Keyring.Get(keyringService, s.user(project))
	if gerr != nil {
		if errors.Is(gerr, platform.ErrNotFound) {
			return entry{}, false, nil
		}
		// A keyring that cannot be read (locked, unreachable) says nothing about whether an identity is stored: never treat it as
		// empty, or the next write would replace an approved identity with a new key.
		return entry{}, false, errors.New("contributor: the OS keyring could not be read (is it locked?); nothing was changed")
	}
	if json.Unmarshal([]byte(secret), &e) != nil || e.Seed == "" {
		return entry{}, false, errors.New("contributor: the keyring entry is not usable")
	}
	return e, true, nil
}

func (s Store) readFile(project string) (entry, bool, error) {
	if _, err := os.Stat(s.KeyFile); err != nil {
		if os.IsNotExist(err) {
			return entry{}, false, nil
		}
		return entry{}, false, unreadable(err)
	}
	if err := platform.CheckSecretFile(s.KeyFile); err != nil {
		if errors.Is(err, platform.ErrNotOwnerOnly) {
			return entry{}, false, fmt.Errorf("%w: %w", ErrKeyFileTooOpen, err)
		}
		return entry{}, false, unreadable(err)
	}
	raw, err := os.ReadFile(s.KeyFile) //nolint:gosec // G304: the key file is the path the person named for their own key
	if err != nil {
		return entry{}, false, unreadable(err)
	}
	var e entry
	if json.Unmarshal(raw, &e) != nil || e.Seed == "" {
		return entry{}, false, errors.New("contributor: the key file is not usable")
	}
	if normalServer(e.Server) != normalServer(s.ServerURL) || e.Project != project {
		return entry{}, false, errors.New("contributor: the key file belongs to another server or project")
	}
	return e, true, nil
}

// unreadable explains a key file that cannot be read. The usual cause in a container is a file made by another user (a
// connect run as root leaves a mode 0600 file the worker user cannot open), so a permission failure says so.
func unreadable(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return errors.New("contributor: cannot read the key file: permission denied; is the file owned by the user this process runs as?")
	}
	return errors.New("contributor: cannot read the key file")
}

func (s Store) write(project string, e entry) error {
	if s.KeyFile != "" {
		e.Server, e.Project = normalServer(s.ServerURL), project
		raw, err := json.Marshal(e)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(filepath.Dir(s.KeyFile), 0o700); err != nil {
			return errors.New("contributor: cannot create the key file's directory")
		}
		if err := platform.WriteFileAtomicOwnerOnly(s.KeyFile, append(raw, '\n')); err != nil {
			if errors.Is(err, platform.ErrNotOwnerOnly) {
				return errors.New("contributor: the key file could not be made owner-only, so it was removed; " +
					"put it on an NTFS volume (Windows) or a file system with permissions, and connect again")
			}
			return errors.New("contributor: cannot write the key file")
		}
		return nil
	}
	raw, err := json.Marshal(e)
	if err != nil {
		return err
	}
	if err := s.Keyring.Set(keyringService, s.user(project), string(raw)); err != nil {
		return errors.New("contributor: the OS keyring refused to store the contributor key")
	}
	return nil
}

func keyFromSeed(seed string) (ed25519.PrivateKey, error) {
	raw, err := base64.StdEncoding.DecodeString(seed)
	if err != nil || len(raw) != ed25519.SeedSize {
		return nil, errors.New("contributor: the stored contributor key is not usable")
	}
	return ed25519.NewKeyFromSeed(raw), nil
}

// Identity returns the approved identity of the project, or ErrNoIdentity when the connection was never approved. A key file
// that other users can read, or that is damaged or belongs elsewhere, is an error of its own.
func (s Store) Identity(project string) (id string, key ed25519.PrivateKey, err error) {
	e, found, err := s.read(project)
	if err != nil {
		return "", nil, err
	}
	if !found || e.ID == "" {
		return "", nil, ErrNoIdentity
	}
	k, err := keyFromSeed(e.Seed)
	if err != nil {
		return "", nil, err
	}
	return e.ID, k, nil
}

// Load is Identity without the reason: ok is false for any failure.
func (s Store) Load(project string) (id string, key ed25519.PrivateKey, ok bool) {
	id, key, err := s.Identity(project)
	return id, key, err == nil
}

// LoadOrCreate returns the project's contributor key, making and storing a new one when there is none. An interrupted
// connection therefore reuses its key, and the server assigns the same id.
func (s Store) LoadOrCreate(project string) (ed25519.PrivateKey, error) {
	if s.KeyFile == "" && s.Keyring == nil {
		return nil, errors.New("contributor: no OS keyring or key file to keep the contributor key in")
	}
	e, found, err := s.read(project)
	if err != nil {
		return nil, err
	}
	if found {
		return keyFromSeed(e.Seed)
	}
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("contributor: generate the contributor key: %w", err)
	}
	if err := s.write(project, entry{Seed: base64.StdEncoding.EncodeToString(priv.Seed())}); err != nil {
		return nil, err
	}
	return priv, nil
}

// SaveID stores the server-assigned id next to the key.
func (s Store) SaveID(project, id string) error {
	e, found, err := s.read(project)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("contributor: the contributor key is missing")
	}
	e.ID = id
	return s.write(project, e)
}

// RefuseInside returns an error when path lies inside dir (or is dir): a key must never be written under a checkout or a
// scratch tree, which are copied, scanned and published. An empty path or dir is not a violation.
func RefuseInside(path, dir string) error {
	if path == "" || dir == "" {
		return nil
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return errors.New("contributor: cannot resolve the key file path")
	}
	root, err := filepath.Abs(dir)
	if err != nil {
		return errors.New("contributor: cannot resolve the tree path")
	}
	abs, root = resolve(abs), resolve(root)
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return nil // different volumes: not inside
	}
	if rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))) {
		return fmt.Errorf("contributor: the key file %s lies inside the tree %s; keep it outside any checkout", filepath.Base(abs), filepath.Base(root))
	}
	return nil
}

// resolve follows links in the part of p that exists, so a link into the tree cannot hide a path inside it.
func resolve(p string) string {
	for cur, tail := p, ""; ; {
		if real, err := filepath.EvalSymlinks(cur); err == nil {
			return filepath.Join(real, tail)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return p
		}
		tail = filepath.Join(filepath.Base(cur), tail)
		cur = parent
	}
}

// DefaultKeyFile is where an identity lives when no key file is named and the OS keyring is not asked for: a file in the
// state directory named after the server, so two servers never share one. It holds the identity of one project per server;
// name a key file with --contributor-key-file to keep several.
func DefaultKeyFile(serverURL string) (string, error) {
	dir, err := platform.StateDir(platform.AppName)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256([]byte(normalServer(serverURL)))
	return filepath.Join(dir, "contributor-"+hex.EncodeToString(sum[:6])+".key"), nil
}

// NewStore picks the store: the named key file; else the OS keyring when one is given (an explicit opt-in); else the default
// key file, a mode 0600 file that can be written without a keyring.
func NewStore(keyFile string, keyring platform.Keyring, serverURL string) Store {
	if keyFile == "" && keyring == nil {
		if path, err := DefaultKeyFile(serverURL); err == nil {
			keyFile = path
		}
	}
	if keyFile != "" {
		return Store{KeyFile: keyFile, ServerURL: serverURL}
	}
	return Store{Keyring: keyring, ServerURL: serverURL}
}
