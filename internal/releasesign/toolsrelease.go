package releasesign

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strings"

	"reddington/internal/protocol"
)

// TypeToolsRelease is the type field of a tools release file: the signed list of the reddington-tools binaries of one
// release. It is its own document type, so a signature over it is never a signature over a client release.
const TypeToolsRelease = "reddington-tools-release-v1"

// maxToolsFiles bounds the files one tools release lists.
const maxToolsFiles = 16

// ToolsFile is one file of a tools release: its name on the release page and the SHA-256 of its bytes.
type ToolsFile struct {
	Name   string `json:"name"`
	SHA256 string `json:"sha256"`
}

// ToolsRelease is the signed list of the reddington-tools binaries of one release. A decomposition project's CI downloads
// a pinned release and checks each binary against it; the release key signs the canonical bytes, and the signature is a
// separate file, as for a client release. There is no channel, sequence or installed version: the project names the
// release it wants, so nothing is rolled forward or back by this file.
type ToolsRelease struct {
	// Files lists every binary, sorted by name, names unique.
	Files []ToolsFile `json:"files"`
	// KeyID names the release key that signs this file.
	KeyID string `json:"key_id"`
	// Type is TypeToolsRelease.
	Type string `json:"type"`
	// Version is MAJOR.MINOR.PATCH with no prefix or suffix.
	Version string `json:"version"`
}

// ParseToolsRelease reads a tools release file. It refuses anything but one valid release in canonical form. It does not
// check a signature: VerifyTools does.
func ParseToolsRelease(data []byte) (ToolsRelease, error) {
	var r ToolsRelease
	if err := decodeCanonical(data, &r); err != nil {
		return ToolsRelease{}, err
	}
	if err := validateToolsRelease(r); err != nil {
		return ToolsRelease{}, err
	}
	return r, nil
}

// validateToolsRelease checks every field's form.
func validateToolsRelease(r ToolsRelease) error {
	if r.Type != TypeToolsRelease {
		return refuse(ReasonMalformed, fmt.Sprintf("type must be %q", TypeToolsRelease))
	}
	if _, err := ParseVersion(r.Version); err != nil {
		return refuse(ReasonMalformed, err.Error())
	}
	if !isKeyID(r.KeyID) {
		return refuse(ReasonMalformed, "key_id must be 64 lower-case hex characters")
	}
	if len(r.Files) == 0 || len(r.Files) > maxToolsFiles {
		return refuse(ReasonMalformed, fmt.Sprintf("files must list 1 to %d files", maxToolsFiles))
	}
	lowered := make(map[string]bool, len(r.Files))
	for i, f := range r.Files {
		if !isPlainName(f.Name) {
			return refuse(ReasonMalformed, fmt.Sprintf("files[%d].name is not a plain file name", i))
		}
		if !isLowerHex(f.SHA256, sha256.Size*2) {
			return refuse(ReasonMalformed, fmt.Sprintf("files[%d].sha256 must be 64 lower-case hex characters", i))
		}
		if i > 0 && r.Files[i-1].Name >= f.Name {
			return refuse(ReasonMalformed, "files must be sorted by name with no name repeated")
		}
		key := strings.ToLower(f.Name)
		if lowered[key] {
			return refuse(ReasonMalformed, fmt.Sprintf("files[%d].name differs from another only in case, "+
				"and the two collide on a case-insensitive file system", i))
		}
		lowered[key] = true
	}
	return nil
}

// EncodeToolsRelease returns the canonical bytes of a tools release, after the same checks ParseToolsRelease makes.
func EncodeToolsRelease(r ToolsRelease) ([]byte, error) {
	if err := validateToolsRelease(r); err != nil {
		return nil, err
	}
	data, err := protocol.CanonicalJSON(r)
	if err != nil {
		return nil, fmt.Errorf("encode tools release: %w", err)
	}
	return data, nil
}

// PrepareToolsRelease completes a draft for signing by pub's key: it fills an empty type and key id and sorts the files by
// name. A field the draft does fill must already agree.
func PrepareToolsRelease(draft ToolsRelease, pub ed25519.PublicKey) (ToolsRelease, error) {
	if len(pub) != ed25519.PublicKeySize {
		return ToolsRelease{}, errors.New("prepare tools release: no release public key")
	}
	r := draft
	r.Files = append([]ToolsFile(nil), draft.Files...)
	sort.Slice(r.Files, func(i, j int) bool { return r.Files[i].Name < r.Files[j].Name })
	if r.Type == "" {
		r.Type = TypeToolsRelease
	}
	id := KeyID(pub)
	if r.KeyID == "" {
		r.KeyID = id
	} else if !sameKeyID(r.KeyID, id) {
		return ToolsRelease{}, errors.New("prepare tools release: the draft's key_id is not the signing key's")
	}
	if _, err := EncodeToolsRelease(r); err != nil {
		return ToolsRelease{}, err
	}
	return r, nil
}

// SignToolsRelease returns the canonical bytes of r and the release key's detached signature over them. r.KeyID must name
// priv's public key.
func SignToolsRelease(priv ed25519.PrivateKey, r ToolsRelease) (data, sig []byte, err error) {
	pub, err := PublicOf(priv)
	if err != nil {
		return nil, nil, err
	}
	if !sameKeyID(r.KeyID, KeyID(pub)) {
		return nil, nil, errors.New("sign tools release: key_id does not name the signing key")
	}
	data, err = EncodeToolsRelease(r)
	if err != nil {
		return nil, nil, err
	}
	return data, ed25519.Sign(priv, data), nil
}

// VerifyTools decides whether the tools release in data, signed by sig (the raw 64 signature bytes; see ParseSignature), is
// one the state trusts. The checks run in this order and the first that fails is the reason: the state, the file's form, a
// revoked key, a blocked key, a key that is not current, the signature, and a blocked version. It is pure: no clock, file or
// network.
//
// The root key is not needed: a state with no root key is checked for its release key, revoked keys and block list alone, so a
// project can pin the release key by itself. A state that does hold a root key is validated whole, as for a client release.
func VerifyTools(state State, data, sig []byte) (ToolsRelease, error) {
	validate := state.validate
	if len(state.RootKey) == 0 {
		validate = state.validateWithoutRoot
	}
	if err := validate(); err != nil {
		return ToolsRelease{}, err
	}
	r, err := ParseToolsRelease(data)
	if err != nil {
		return ToolsRelease{}, err
	}
	if containsKeyID(state.Revoked, r.KeyID) {
		return ToolsRelease{}, refuse(ReasonKeyRevoked, r.KeyID)
	}
	if containsKeyID(state.Blocked.KeyIDs, r.KeyID) {
		return ToolsRelease{}, refuse(ReasonKeyBlocked, r.KeyID)
	}
	if len(state.ReleaseKey) == 0 {
		return ToolsRelease{}, refuse(ReasonKeyNotCurrent, "there is no current release key")
	}
	if !sameKeyID(r.KeyID, KeyID(state.ReleaseKey)) {
		return ToolsRelease{}, refuse(ReasonKeyNotCurrent, r.KeyID)
	}
	if !verifySignature(state.ReleaseKey, data, sig) {
		return ToolsRelease{}, refuse(ReasonBadSignature, "the signature does not verify with the current release key")
	}
	if contains(state.Blocked.Versions, r.Version) {
		return ToolsRelease{}, refuse(ReasonVersionBlocked, r.Version)
	}
	return r, nil
}

// CheckToolsFile checks a downloaded file against the tools release: name must be listed and sum must be its SHA-256. The
// digests are compared in constant time.
func CheckToolsFile(r ToolsRelease, name string, sum [sha256.Size]byte) error {
	for _, f := range r.Files {
		if f.Name != name {
			continue
		}
		want, err := hex.DecodeString(f.SHA256)
		if err != nil || len(want) != sha256.Size {
			return refuse(ReasonMalformed, "the listed sha256 is not 32 hex bytes")
		}
		if subtle.ConstantTimeCompare(want, sum[:]) != 1 {
			return refuse(ReasonFileDigestMismatch, name)
		}
		return nil
	}
	return refuse(ReasonFileNotListed, name)
}
